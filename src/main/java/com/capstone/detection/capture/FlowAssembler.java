package com.capstone.detection.capture;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 개별 패킷들을 양방향 5-Tuple(IP/Port/Protocol) 기준으로 묶어 Flow 를 생성하고,
 * CICFlowMeter / CICIDS2017 호환 Feature 맵으로 변환한다.
 */
public class FlowAssembler {

    /** CICFlowMeter 기본 Idle 판정 임계값: 5초 (5,000,000 us) */
    private static final long ACTIVITY_TIMEOUT_MICROS = 5_000_000L;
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
     * 패킷 1개를 반영한다. TCP FIN/RST 또는 최대 지속 시간 도달로 즉시 완료된 Flow 가 있으면 반환한다.
     */
    public synchronized Map<String, Object> accept(ParsedPacket pkt) {
        if (!pkt.isIpFlowCandidate()) {
            return null;
        }
        String key = canonicalKey(pkt.srcIp(), pkt.srcPort(), pkt.dstIp(), pkt.dstPort(), pkt.ipProtocolNumber());
        FlowState state = activeFlows.get(key);

        if (state != null && (pkt.timestampMicros() - state.lastSeenMicros > idleTimeoutMicros
                || pkt.timestampMicros() - state.firstSeenMicros >= maxDurationMicros)) {
            activeFlows.remove(key);
            Map<String, Object> finished = state.toFeatureMap();
            FlowState next = new FlowState(pkt);
            activeFlows.put(key, next);
            return finished;
        }

        if (state == null) {
            state = new FlowState(pkt);
            activeFlows.put(key, state);
        } else {
            state.addPacket(pkt);
        }

        // TCP 종료 플래그(RST 또는 양방향 FIN 이후)이고 최소 2패킷 이상이면 Flow 마감
        if ((pkt.rst() || state.finCount >= 2) && state.totalPackets() >= 2) {
            activeFlows.remove(key);
            return state.toFeatureMap();
        }
        return null;
    }

    /**
     * 비활성 타임아웃이 지났거나 최대 지속 시간을 넘긴 Flow 들을 꺼내 Feature 맵 리스트로 반환한다.
     */
    public synchronized List<Map<String, Object>> flushExpired(long nowMicros) {
        List<Map<String, Object>> completed = new ArrayList<>();
        Iterator<Map.Entry<String, FlowState>> it = activeFlows.entrySet().iterator();
        while (it.hasNext()) {
            FlowState st = it.next().getValue();
            if (nowMicros - st.lastSeenMicros >= idleTimeoutMicros
                    || nowMicros - st.firstSeenMicros >= maxDurationMicros) {
                it.remove();
                completed.add(st.toFeatureMap());
            }
        }
        return completed;
    }

    /**
     * 수집 종료 또는 오프라인 PCAP 분석 완료 시 남아 있는 모든 Flow 를 배출한다.
     */
    public synchronized List<Map<String, Object>> flushAll() {
        List<Map<String, Object>> all = new ArrayList<>(activeFlows.size());
        for (FlowState st : activeFlows.values()) {
            all.add(st.toFeatureMap());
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
        long lastSeenMicros;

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
            this.srcIp = first.srcIp();
            this.srcPort = first.srcPort();
            this.dstIp = first.dstIp();
            this.dstPort = first.dstPort();
            this.protocol = first.ipProtocolNumber();
            this.firstSeenMicros = first.timestampMicros();
            this.lastSeenMicros = first.timestampMicros();
            this.activeStartMicros = first.timestampMicros();
            this.lastActiveMicros = first.timestampMicros();
            applyPacket(first, true);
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

            m.put("Fwd PSH Flags", (double) fwdPshFlags);
            m.put("Bwd PSH Flags", (double) bwdPshFlags);
            m.put("Fwd URG Flags", (double) fwdUrgFlags);
            m.put("Bwd URG Flags", (double) bwdUrgFlags);

            m.put("Fwd Header Length", (double) fwdHeaderBytes);
            m.put("Bwd Header Length", (double) bwdHeaderBytes);
            m.put("Fwd Packets/s", durationMicros > 0 ? fwdPackets / durationSec : 0.0);
            m.put("Bwd Packets/s", durationMicros > 0 ? bwdPackets / durationSec : 0.0);

            m.put("Min Packet Length", allLen.minOrZero());
            m.put("Max Packet Length", allLen.maxOrZero());
            m.put("Packet Length Mean", allLen.meanOrZero());
            m.put("Packet Length Std", allLen.stdOrZero());
            m.put("Packet Length Variance", allLen.varianceOrZero());

            m.put("FIN Flag Count", (double) finCount);
            m.put("SYN Flag Count", (double) synCount);
            m.put("RST Flag Count", (double) rstCount);
            m.put("PSH Flag Count", (double) pshCount);
            m.put("ACK Flag Count", (double) ackCount);
            m.put("URG Flag Count", (double) urgCount);
            m.put("CWE Flag Count", (double) cweCount);
            m.put("ECE Flag Count", (double) eceCount);

            m.put("Down/Up Ratio", fwdPackets > 0 ? Math.floor((double) bwdPackets / fwdPackets) : 0.0);
            m.put("Average Packet Size", totBytes / totPkts);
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

            m.put("Init_Win_bytes_forward", (double) Math.max(initWinFwd, 0));
            m.put("Init_Win_bytes_backward", (double) Math.max(initWinBwd, 0));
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
