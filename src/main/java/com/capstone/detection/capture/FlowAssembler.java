package com.capstone.detection.capture;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 개별 패킷들을 양방향 5-Tuple(IP/Port/Protocol) 기준으로 묶어 Flow 를 생성하고,
 * CICFlowMeter v3 / CICIDS2017 호환 Feature 맵으로 변환한다.
 *
 * <ul>
 *   <li>CICIDS2017 규격 일치: 미관측 TCP Window 는 -1 유지 (0으로 클램핑 시 PortScan RST 오탐 방지)</li>
 *   <li>CICFlowMeter v3 플래그 규격 일치: FIN/SYN/RST/PSH/ACK/URG/CWE/ECE 및 Fwd PSH 는 이진 존재 여부(0/1)</li>
 *   <li>중간 합류(mid-stream) 연결의 방향 정규화(클라이언트 임시 포트 → 서버 서비스 포트)</li>
 *   <li>TCP FIN/RST 종료 직후 도착하는 후속 ACK 흡수(유예 시간) 및 무의미한 중간 고아 ACK 단편 제거</li>
 * </ul>
 */
public class FlowAssembler {

    /** CICFlowMeter 기본 Idle 판정 임계값: 5초 (5,000,000 us) */
    private static final long ACTIVITY_TIMEOUT_MICROS = 5_000_000L;
    /** TCP FIN/RST 종료 이후 후속 ACK/재전송 흡수 유예 시간: 1.2초 */
    private static final long TCP_CLOSE_GRACE_MICROS = 1_200_000L;

    private static final Set<Integer> COMMON_SERVER_PORTS = Set.of(
            20, 21, 22, 23, 25, 53, 67, 68, 80, 88, 110, 123, 135, 137, 138, 139,
            143, 161, 389, 443, 445, 465, 514, 587, 636, 993, 995,
            1433, 1521, 1900, 3000, 3306, 3389, 5000, 5173, 5228, 5353, 5355,
            5432, 5672, 6379, 8000, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 27017
    );

    private static final DateTimeFormatter TS_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());

    private final long idleTimeoutMicros;
    private final long maxDurationMicros;
    private final Map<String, FlowState> activeFlows = new LinkedHashMap<>();

    public FlowAssembler(int idleTimeoutSeconds, int maxDurationSeconds) {
        this.idleTimeoutMicros = Math.max(1, idleTimeoutSeconds) * 1_000_000L;
        this.maxDurationMicros = Math.max(5, maxDurationSeconds) * 1_000_000L;
    }

    /**
     * 패킷 1개를 반영한다. 기존 Flow 가 타임아웃/최대 지속시간/새 SYN 재사용으로 마감되면 반환한다.
     */
    public synchronized Map<String, Object> accept(ParsedPacket pkt) {
        if (!pkt.isIpFlowCandidate()) {
            return null;
        }
        String key = canonicalKey(pkt.srcIp(), pkt.srcPort(), pkt.dstIp(), pkt.dstPort(), pkt.ipProtocolNumber());
        FlowState state = activeFlows.get(key);

        if (state != null) {
            long idleGap = pkt.timestampMicros() - state.lastSeenMicros;
            long totalDur = pkt.timestampMicros() - state.firstSeenMicros;
            boolean closeGraceExpired = state.closingSinceMicros >= 0
                    && (pkt.timestampMicros() - state.closingSinceMicros >= TCP_CLOSE_GRACE_MICROS);
            boolean newSynAfterClose = state.closingSinceMicros >= 0 && pkt.syn() && !pkt.ack();

            if (idleGap > idleTimeoutMicros || totalDur >= maxDurationMicros || closeGraceExpired || newSynAfterClose) {
                activeFlows.remove(key);
                Map<String, Object> finished = state.isMidStreamNoiseFragment() ? null : state.toFeatureMap();
                FlowState next = new FlowState(pkt);
                activeFlows.put(key, next);
                return finished;
            }

            state.addPacket(pkt);
            return null;
        }

        FlowState created = new FlowState(pkt);
        activeFlows.put(key, created);
        return null;
    }

    /**
     * 비활성 타임아웃, 종료 유예 시간, 또는 최대 지속 시간을 넘긴 Flow 들을 꺼내 Feature 맵 리스트로 반환한다.
     */
    public synchronized List<Map<String, Object>> flushExpired(long nowMicros) {
        List<Map<String, Object>> completed = new ArrayList<>();
        Iterator<Map.Entry<String, FlowState>> it = activeFlows.entrySet().iterator();
        while (it.hasNext()) {
            FlowState st = it.next().getValue();
            boolean expired = (nowMicros - st.lastSeenMicros >= idleTimeoutMicros)
                    || (nowMicros - st.firstSeenMicros >= maxDurationMicros)
                    || (st.closingSinceMicros >= 0 && nowMicros - st.lastSeenMicros >= TCP_CLOSE_GRACE_MICROS);
            if (expired) {
                it.remove();
                if (!st.isMidStreamNoiseFragment()) {
                    completed.add(st.toFeatureMap());
                }
            }
        }
        return completed;
    }

    /**
     * 수집 종료 또는 오프라인 PCAP 분석 완료 시 남아 있는 유효 Flow 를 배출한다.
     */
    public synchronized List<Map<String, Object>> flushAll() {
        List<Map<String, Object>> all = new ArrayList<>(activeFlows.size());
        for (FlowState st : activeFlows.values()) {
            if (!st.isMidStreamNoiseFragment()) {
                all.add(st.toFeatureMap());
            }
        }
        activeFlows.clear();
        return all;
    }

    public synchronized int activeFlowCount() {
        return activeFlows.size();
    }

    private static String canonicalKey(String ipA, int portA, String ipB, int portB, int proto) {
        String sideA = ipA + ":" + portA;
        String sideB = ipB + ":" + portB;
        return (sideA.compareTo(sideB) <= 0)
                ? sideA + "<->" + sideB + "/" + proto
                : sideB + "<->" + sideA + "/" + proto;
    }

    private static boolean shouldSwapMidStreamDirection(ParsedPacket first) {
        // 명시적 연결 시작 SYN(ACK 없음) 패킷이면 송신자가 확실한 클라이언트(Forward)
        if ("TCP".equals(first.protocolType()) && first.syn() && !first.ack()) {
            return false;
        }
        // SYN+ACK 패킷이면 송신자가 서버이므로 방향 반전
        if ("TCP".equals(first.protocolType()) && first.syn() && first.ack()) {
            return true;
        }
        int sp = first.srcPort();
        int dp = first.dstPort();
        boolean srcIsServer = (sp > 0 && sp < 1024) || COMMON_SERVER_PORTS.contains(sp);
        boolean dstIsServer = (dp > 0 && dp < 1024) || COMMON_SERVER_PORTS.contains(dp);
        // 서버 서비스 포트 -> 클라이언트 임시 포트(>=10240) 응답 패킷부터 캡처된 경우 정규화
        return srcIsServer && !dstIsServer && dp >= 10240;
    }

    // ---------------------------------------------------------------- 통계 누적용 내부 클래스

    private static final class RunningStats {
        long count;
        double sum;
        double min = Double.POSITIVE_INFINITY;
        double max = Double.NEGATIVE_INFINITY;
        double mean;
        double m2;

        void add(double x) {
            count++;
            sum += x;
            if (x < min) min = x;
            if (x > max) max = x;
            double delta = x - mean;
            mean += delta / count;
            double delta2 = x - mean;
            m2 += delta * delta2;
        }

        double minOrZero() { return count == 0 ? 0.0 : min; }
        double maxOrZero() { return count == 0 ? 0.0 : max; }
        double meanOrZero() { return count == 0 ? 0.0 : mean; }
        double varianceOrZero() { return count < 2 ? 0.0 : m2 / (count - 1); }
        double stdOrZero() { return Math.sqrt(varianceOrZero()); }
    }

    private static final class FlowState {
        final String srcIp;
        final int srcPort;
        final String dstIp;
        final int dstPort;
        final int protocol;
        final long firstSeenMicros;
        final boolean sawInitialSyn;
        long lastSeenMicros;
        long closingSinceMicros = -1L;

        long lastFwdMicros = -1;
        long lastBwdMicros = -1;
        long activeStartMicros;
        long lastActiveMicros;

        long fwdPackets;
        long bwdPackets;
        long fwdHeaderBytes;
        long bwdHeaderBytes;
        long actDataPktFwd;
        int minSegSizeFwd = Integer.MAX_VALUE;
        int initWinFwd = -1;
        int initWinBwd = -1;

        long fwdPshFlags, bwdPshFlags, fwdUrgFlags, bwdUrgFlags;
        long finCount, synCount, rstCount, pshCount, ackCount, urgCount, cweCount, eceCount;

        final RunningStats fwdLen = new RunningStats();
        final RunningStats bwdLen = new RunningStats();
        final RunningStats allLen = new RunningStats();
        final RunningStats flowIat = new RunningStats();
        final RunningStats fwdIat = new RunningStats();
        final RunningStats bwdIat = new RunningStats();
        final RunningStats activeStats = new RunningStats();
        final RunningStats idleStats = new RunningStats();

        FlowState(ParsedPacket first) {
            boolean swap = shouldSwapMidStreamDirection(first);
            this.srcIp = swap ? first.dstIp() : first.srcIp();
            this.srcPort = swap ? first.dstPort() : first.srcPort();
            this.dstIp = swap ? first.srcIp() : first.dstIp();
            this.dstPort = swap ? first.srcPort() : first.dstPort();
            this.protocol = first.ipProtocolNumber();
            this.firstSeenMicros = first.timestampMicros();
            this.lastSeenMicros = first.timestampMicros();
            this.activeStartMicros = first.timestampMicros();
            this.lastActiveMicros = first.timestampMicros();
            this.sawInitialSyn = "TCP".equals(first.protocolType()) && first.syn();

            // CICFlowMeter v3 BasicFlow 호환: 초기 패킷 길이가 pktStats 에 선반영되는 특성 재현
            allLen.add(Math.max(0, first.payloadLength()));
            applyPacket(first, !swap);
            updateClosingState(first, first.timestampMicros());
        }

        void addPacket(ParsedPacket pkt) {
            long ts = Math.max(pkt.timestampMicros(), lastSeenMicros);
            long iat = ts - lastSeenMicros;
            flowIat.add(iat);

            if (iat > ACTIVITY_TIMEOUT_MICROS) {
                long activeDur = lastActiveMicros - activeStartMicros;
                if (activeDur > 0) {
                    activeStats.add(activeDur);
                }
                idleStats.add(iat);
                activeStartMicros = ts;
            }
            lastActiveMicros = ts;
            lastSeenMicros = ts;

            boolean forward = srcIp.equals(pkt.srcIp()) && srcPort == pkt.srcPort();
            applyPacket(pkt, forward);
            updateClosingState(pkt, ts);
        }

        private void updateClosingState(ParsedPacket pkt, long ts) {
            if (protocol == 6 && closingSinceMicros < 0 && (pkt.rst() || finCount >= 2)) {
                closingSinceMicros = ts;
            }
        }

        private void applyPacket(ParsedPacket pkt, boolean forward) {
            long ts = Math.max(pkt.timestampMicros(), firstSeenMicros);
            double len = Math.max(0, pkt.payloadLength());
            int hdr = Math.max(0, pkt.headerLength());

            allLen.add(len);
            if (forward) {
                if (lastFwdMicros >= 0) {
                    fwdIat.add(Math.max(0, ts - lastFwdMicros));
                }
                lastFwdMicros = ts;
                fwdPackets++;
                fwdLen.add(len);
                fwdHeaderBytes += hdr;
                if (len >= 1.0) actDataPktFwd++;
                if (hdr > 0 && hdr < minSegSizeFwd) minSegSizeFwd = hdr;
                if (initWinFwd < 0 && pkt.tcpWindow() >= 0) initWinFwd = pkt.tcpWindow();
                if (pkt.psh()) fwdPshFlags++;
                if (pkt.urg()) fwdUrgFlags++;
            } else {
                if (lastBwdMicros >= 0) {
                    bwdIat.add(Math.max(0, ts - lastBwdMicros));
                }
                lastBwdMicros = ts;
                bwdPackets++;
                bwdLen.add(len);
                bwdHeaderBytes += hdr;
                if (initWinBwd < 0 && pkt.tcpWindow() >= 0) initWinBwd = pkt.tcpWindow();
                if (pkt.psh()) bwdPshFlags++;
                if (pkt.urg()) bwdUrgFlags++;
            }

            if (pkt.fin()) finCount++;
            if (pkt.syn()) synCount++;
            if (pkt.rst()) rstCount++;
            if (pkt.psh()) pshCount++;
            if (pkt.ack()) ackCount++;
            if (pkt.urg()) urgCount++;
            if (pkt.cwr()) cweCount++;
            if (pkt.ece()) eceCount++;
        }

        long totalPackets() {
            return fwdPackets + bwdPackets;
        }

        /**
         * 캡처 시작 전 이미 맺어져 있던 기존 TCP 세션에서 흘러나온 순수 Keep-Alive / 잔여 ACK·FIN 단편인지 판별.
         * (SYN 없이 페이로드가 0바이트이고 패킷 수가 4개 이하인 제어 단편은 독립 Flow 로 볼 수 없으며 PortScan 오탐의 주원인임)
         */
        boolean isMidStreamNoiseFragment() {
            if (protocol != 6) {
                return false;
            }
            if (srcPort == 0 || dstPort == 0 || (srcIp != null && srcIp.equals(dstIp) && !srcIp.startsWith("127.") && !"::1".equals(srcIp))) {
                return false;
            }
            double payloadSum = fwdLen.sum + bwdLen.sum;
            if (!sawInitialSyn && synCount == 0 && payloadSum == 0.0 && totalPackets() <= 4) {
                // 단, ACK 없는 순수 FIN/NULL/Xmas 스캔 패킷(ackCount == 0)은 보존
                return ackCount > 0;
            }
            return false;
        }

        private static double flagPresence(long cnt) {
            return cnt > 0 ? 1.0 : 0.0;
        }

        Map<String, Object> toFeatureMap() {
            long durationMicros = Math.max(0L, lastSeenMicros - firstSeenMicros);
            double durationSec = Math.max(durationMicros / 1_000_000.0, 1e-6);
            long totPkts = Math.max(1L, totalPackets());
            double totBytes = fwdLen.sum + bwdLen.sum;

            String flowId = srcIp + "-" + dstIp + "-" + srcPort + "-" + dstPort + "-" + protocol;
            String tsStr = TS_FMT.format(Instant.ofEpochMilli(firstSeenMicros / 1000L));

            Map<String, Object> m = new LinkedHashMap<>(90);
            m.put("Flow ID", flowId);
            m.put("Timestamp", tsStr);
            m.put("Source IP", srcIp);
            m.put("Source Port", srcPort);
            m.put("Destination IP", dstIp);
            m.put("Destination Port", dstPort);
            m.put("Protocol", protocol);

            m.put("Flow Duration", (double) durationMicros);
            m.put("Total Fwd Packets", (double) fwdPackets);
            m.put("Total Backward Packets", (double) bwdPackets);
            m.put("Total Length of Fwd Packets", fwdLen.sum);
            m.put("Total Length of Bwd Packets", bwdLen.sum);

            m.put("Fwd Packet Length Max", fwdLen.maxOrZero());
            m.put("Fwd Packet Length Min", fwdLen.minOrZero());
            m.put("Fwd Packet Length Mean", fwdLen.meanOrZero());
            m.put("Fwd Packet Length Std", fwdLen.stdOrZero());

            m.put("Bwd Packet Length Max", bwdLen.maxOrZero());
            m.put("Bwd Packet Length Min", bwdLen.minOrZero());
            m.put("Bwd Packet Length Mean", bwdLen.meanOrZero());
            m.put("Bwd Packet Length Std", bwdLen.stdOrZero());

            m.put("Flow Bytes/s", durationMicros > 0 ? totBytes / durationSec : 0.0);
            m.put("Flow Packets/s", durationMicros > 0 ? totPkts / durationSec : 0.0);

            m.put("Flow IAT Mean", flowIat.meanOrZero());
            m.put("Flow IAT Std", flowIat.stdOrZero());
            m.put("Flow IAT Max", flowIat.maxOrZero());
            m.put("Flow IAT Min", flowIat.minOrZero());

            m.put("Fwd IAT Total", fwdIat.sum);
            m.put("Fwd IAT Mean", fwdIat.meanOrZero());
            m.put("Fwd IAT Std", fwdIat.stdOrZero());
            m.put("Fwd IAT Max", fwdIat.maxOrZero());
            m.put("Fwd IAT Min", fwdIat.minOrZero());

            m.put("Bwd IAT Total", bwdIat.sum);
            m.put("Bwd IAT Mean", bwdIat.meanOrZero());
            m.put("Bwd IAT Std", bwdIat.stdOrZero());
            m.put("Bwd IAT Max", bwdIat.maxOrZero());
            m.put("Bwd IAT Min", bwdIat.minOrZero());

            m.put("Fwd PSH Flags", flagPresence(fwdPshFlags));
            m.put("Bwd PSH Flags", flagPresence(bwdPshFlags));
            m.put("Fwd URG Flags", flagPresence(fwdUrgFlags));
            m.put("Bwd URG Flags", flagPresence(bwdUrgFlags));

            m.put("Fwd Header Length", (double) fwdHeaderBytes);
            m.put("Bwd Header Length", (double) bwdHeaderBytes);
            m.put("Fwd Packets/s", durationMicros > 0 ? fwdPackets / durationSec : 0.0);
            m.put("Bwd Packets/s", durationMicros > 0 ? bwdPackets / durationSec : 0.0);

            m.put("Min Packet Length", allLen.minOrZero());
            m.put("Max Packet Length", allLen.maxOrZero());
            m.put("Packet Length Mean", allLen.meanOrZero());
            m.put("Packet Length Std", allLen.stdOrZero());
            m.put("Packet Length Variance", allLen.varianceOrZero());

            m.put("FIN Flag Count", flagPresence(finCount));
            m.put("SYN Flag Count", flagPresence(synCount));
            m.put("RST Flag Count", flagPresence(rstCount));
            m.put("PSH Flag Count", flagPresence(pshCount));
            m.put("ACK Flag Count", flagPresence(ackCount));
            m.put("URG Flag Count", flagPresence(urgCount));
            m.put("CWE Flag Count", flagPresence(cweCount));
            m.put("ECE Flag Count", flagPresence(eceCount));

            m.put("Down/Up Ratio", fwdPackets > 0 ? Math.floor((double) bwdPackets / fwdPackets) : 0.0);
            m.put("Average Packet Size", allLen.sum / totPkts);
            m.put("Avg Fwd Segment Size", fwdLen.meanOrZero());
            m.put("Avg Bwd Segment Size", bwdLen.meanOrZero());

            m.put("Fwd Avg Bytes/Bulk", 0.0);
            m.put("Fwd Avg Packets/Bulk", 0.0);
            m.put("Fwd Avg Bulk Rate", 0.0);
            m.put("Bwd Avg Bytes/Bulk", 0.0);
            m.put("Bwd Avg Packets/Bulk", 0.0);
            m.put("Bwd Avg Bulk Rate", 0.0);

            m.put("Subflow Fwd Packets", (double) fwdPackets);
            m.put("Subflow Fwd Bytes", fwdLen.sum);
            m.put("Subflow Bwd Packets", (double) bwdPackets);
            m.put("Subflow Bwd Bytes", bwdLen.sum);

            // CICIDS2017 호환: TCP Window 가 없는 UDP/단방향은 -1 유지
            m.put("Init_Win_bytes_forward", (double) initWinFwd);
            m.put("Init_Win_bytes_backward", (double) initWinBwd);
            m.put("act_data_pkt_fwd", (double) actDataPktFwd);
            m.put("min_seg_size_forward", (double) (minSegSizeFwd == Integer.MAX_VALUE ? 20 : minSegSizeFwd));

            m.put("Active Mean", activeStats.meanOrZero());
            m.put("Active Std", activeStats.stdOrZero());
            m.put("Active Max", activeStats.maxOrZero());
            m.put("Active Min", activeStats.minOrZero());

            m.put("Idle Mean", idleStats.meanOrZero());
            m.put("Idle Std", idleStats.stdOrZero());
            m.put("Idle Max", idleStats.maxOrZero());
            m.put("Idle Min", idleStats.minOrZero());
            return m;
        }
    }
}
