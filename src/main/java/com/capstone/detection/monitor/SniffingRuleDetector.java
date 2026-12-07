package com.capstone.detection.monitor;

import com.capstone.detection.capture.ParsedPacket;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 로컬 네트워크 패킷 스니핑 및 사전 정찰 의심 행위 탐지기.
 *
 * <ul>
 *   <li>ARP_SPOOFING_SUSPECT: 동일 IP에 대한 유효 유니캐스트 MAC 주소 변조 (MITM 패킷 스니핑 징후)</li>
 *   <li>PORT_SCAN_SUSPECT   : 단일 출발지 IP가 짧은 시간 내 다수 목적지 포트에 연결 시도(SYN 등) 탐색</li>
 *   <li>SYN_FLOOD_SUSPECT   : 단일 출발지 IP가 대량의 SYN 패킷을 응답(ACK) 없이 전송</li>
 *   <li>HOST_SWEEP_SUSPECT  : 단일 출발지 IP가 로컬 서브넷 다수 유니캐스트 호스트를 연속 탐색</li>
 * </ul>
 */
public class SniffingRuleDetector {

    private static final Set<Integer> WELL_KNOWN_SERVICE_PORTS = Set.of(
            20, 21, 22, 23, 25, 53, 67, 68, 80, 88, 110, 123, 135, 137, 138, 139,
            143, 161, 389, 443, 445, 587, 636, 993, 995, 1900, 3306, 3389,
            5228, 5353, 5355, 5432, 8000, 8080, 8443
    );

    private final int portScanThreshold;
    private final int synFloodThreshold;

    /** 기존 학습된 IP -> MAC 매핑 테이블 */
    private final Map<String, String> knownArpTable = new HashMap<>();

    /** 현재 윈도우 누적 상태 */
    private final Map<String, Long> arpReplyByMac = new HashMap<>();
    private final Map<String, Set<Integer>> portsBySrcAndDst = new HashMap<>();
    private final Map<String, Long> synOnlyBySrc = new HashMap<>();
    private final Map<String, Long> ackBySrc = new HashMap<>();
    private final Map<String, Set<String>> discoveryTargetsBySrc = new HashMap<>();
    private final Map<String, Long> craftedPacketsByKey = new HashMap<>();
    private final List<PendingAlert> immediateAlerts = new ArrayList<>();

    private record PendingAlert(String type, String severity, String description, String srcIp, String dstIp) {
    }

    public SniffingRuleDetector(int portScanThreshold, int synFloodThreshold) {
        this.portScanThreshold = Math.max(10, portScanThreshold);
        this.synFloodThreshold = Math.max(30, synFloodThreshold);
    }

    public synchronized void observe(ParsedPacket pkt) {
        // 1. ARP 스푸핑 / MITM 스니핑 징후 감시
        if ("ARP".equals(pkt.protocolType()) && pkt.arpReply()
                && pkt.arpSenderIp() != null && pkt.arpSenderMac() != null) {
            String ip = pkt.arpSenderIp().strip();
            String mac = pkt.arpSenderMac().strip().toLowerCase();
            if (isValidArpHostIp(ip) && isValidUnicastMac(mac)) {
                String prevMac = knownArpTable.put(ip, mac);
                if (prevMac != null && !prevMac.equals(mac)) {
                    immediateAlerts.add(new PendingAlert(
                            "ARP_SPOOFING_SUSPECT",
                            "CRITICAL",
                            String.format("ARP 테이블 변조 의심(패킷 스니핑 징후): IP %s 의 MAC 이 %s → %s 로 변경됨",
                                    ip, prevMac, mac),
                            ip,
                            pkt.arpTargetIp()));
                }
                arpReplyByMac.merge(mac + "|" + ip, 1L, Long::sum);
            }
        }

        if (pkt.srcIp() == null || pkt.dstIp() == null) {
            return;
        }
        String srcIp = pkt.srcIp();
        String dstIp = pkt.dstIp();

        // 1-2. 패킷 빌더(Colasoft/hping3/Scapy) 조작·비정상 헤더 패킷 감시
        if ("TCP".equals(pkt.protocolType()) || "UDP".equals(pkt.protocolType())) {
            String craftReason = detectCraftedHeaderReason(pkt, srcIp, dstIp);
            if (craftReason != null) {
                craftedPacketsByKey.merge(srcIp + "->" + dstIp + "|" + craftReason, 1L, Long::sum);
            }
        }

        // 2. 포트 스캔 추적: 서버의 응답 패킷(ACK/SYN-ACK 또는 서비스 포트 -> 클라이언트 임시 포트)은 제외하고
        //    실제 연결 탐색 패킷(TCP SYN-only / 스텔스 무응답 프로브 / 유니캐스트 UDP 프로브)만 집계
        if ("TCP".equals(pkt.protocolType()) && pkt.dstPort() > 0) {
            boolean synProbe = pkt.syn() && !pkt.ack();
            boolean stealthProbe = !pkt.syn() && !pkt.ack() && pkt.payloadLength() == 0;
            if (synProbe || stealthProbe) {
                String pair = srcIp + "->" + dstIp;
                portsBySrcAndDst.computeIfAbsent(pair, k -> new HashSet<>()).add(pkt.dstPort());
            }
            if (synProbe) {
                synOnlyBySrc.merge(srcIp + "->" + dstIp, 1L, Long::sum);
            } else if (pkt.ack()) {
                ackBySrc.merge(srcIp + "->" + dstIp, 1L, Long::sum);
                // 반대 방향(서버 응답 ACK)도 함께 인정해 정상 병렬 연결이 SYN Flood 로 오탐되지 않도록 보정
                ackBySrc.merge(dstIp + "->" + srcIp, 1L, Long::sum);
            }
        } else if ("UDP".equals(pkt.protocolType()) && pkt.dstPort() > 0) {
            if (!isMulticastOrBroadcast(dstIp) && !isLikelyServerResponse(pkt.srcPort(), pkt.dstPort())) {
                // 일상적인 DNS/NTP/QUIC 응답이나 로컬 멀티캐스트(mDNS/SSDP/NBNS)는 제외
                if (pkt.dstPort() != 5353 && pkt.dstPort() != 5355 && pkt.dstPort() != 1900 && pkt.dstPort() != 137) {
                    String pair = srcIp + "->" + dstIp;
                    portsBySrcAndDst.computeIfAbsent(pair, k -> new HashSet<>()).add(pkt.dstPort());
                }
            }
        }

        // 3. 로컬 네트워크 호스트 스윕 추적: 브로드캐스트/멀티캐스트/루프백 자체 통신 제외, 실제 다수 유니캐스트 호스트 탐색만 집계
        if (!isLoopback(srcIp) && !isLoopback(dstIp) && !isMulticastOrBroadcast(dstIp)) {
            if ("ICMP".equals(pkt.protocolType())
                    || pkt.dstPort() == 137 || pkt.dstPort() == 445) {
                discoveryTargetsBySrc.computeIfAbsent(srcIp, k -> new HashSet<>()).add(dstIp);
            }
        }
    }

    /**
     * 윈도우 마감 시점에 축적된 스니핑·정찰 의심 이벤트를 생성하고 윈도우 카운터를 초기화한다.
     */
    public synchronized List<AnomalyEvent> flushWindow(String timestamp) {
        List<AnomalyEvent> out = new ArrayList<>();

        for (PendingAlert a : immediateAlerts) {
            out.add(new AnomalyEvent(null, timestamp, a.type, a.severity, a.description,
                    "SNIFFING_RULE", a.srcIp, a.dstIp, null, 0.95));
        }
        immediateAlerts.clear();

        // 과도한 Gratuitous ARP 응답 (스푸핑 유지 패킷 징후)
        for (var e : arpReplyByMac.entrySet()) {
            if (e.getValue() >= 30) {
                String[] parts = e.getKey().split("\\|", 2);
                String mac = parts[0];
                String ip = parts.length > 1 ? parts[1] : null;
                out.add(new AnomalyEvent(
                        null, timestamp,
                        "ARP_FLOOD_SUSPECT",
                        "HIGH",
                        String.format("비정상 다량 ARP Reply 감지(스니핑 유도 의심): MAC=%s, IP=%s, 횟수=%d회",
                                mac, ip, e.getValue()),
                        "SNIFFING_RULE",
                        ip, null, null, 0.88));
            }
        }

        // 비정상 조작 패킷 (LAND / Port 0 / NULL 스캔 / Xmas 스캔 / SYN+FIN)
        for (var e : craftedPacketsByKey.entrySet()) {
            String[] parts = e.getKey().split("\\|", 2);
            String[] ips = parts[0].split("->", 2);
            String reason = parts.length > 1 ? parts[1] : "비정상 헤더";
            out.add(new AnomalyEvent(
                    null, timestamp,
                    "CRAFTED_PACKET_SUSPECT",
                    e.getValue() >= 10 ? "CRITICAL" : "HIGH",
                    String.format("비정상 조작 패킷 감지(%s): %s → %s (%d개 패킷)",
                            reason, ips[0], ips.length > 1 ? ips[1] : "?", e.getValue()),
                    "SNIFFING_RULE",
                    ips[0], ips.length > 1 ? ips[1] : null, null, 0.93));
        }

        // 포트 스캔 의심
        for (var e : portsBySrcAndDst.entrySet()) {
            int distinctPorts = e.getValue().size();
            if (distinctPorts >= portScanThreshold) {
                String[] ips = e.getKey().split("->", 2);
                out.add(new AnomalyEvent(
                        null, timestamp,
                        "PORT_SCAN_SUSPECT",
                        distinctPorts >= portScanThreshold * 3 ? "CRITICAL" : "HIGH",
                        String.format("단시간 다수 포트 탐색 감지: %s → %s (%d개 포트 접근 시도)",
                                ips[0], ips[1], distinctPorts),
                        "SNIFFING_RULE",
                        ips[0], ips[1], null, 0.90));
            }
        }

        // SYN Flood / 무응답 연속 SYN 주입 의심
        for (var e : synOnlyBySrc.entrySet()) {
            long syns = e.getValue();
            long acks = ackBySrc.getOrDefault(e.getKey(), 0L);
            boolean unansweredBurst = syns >= 15 && acks == 0;
            boolean synFlood = syns >= synFloodThreshold && syns > (acks + 5L) * 4L;
            if (unansweredBurst || synFlood) {
                String[] ips = e.getKey().split("->", 2);
                out.add(new AnomalyEvent(
                        null, timestamp,
                        "SYN_FLOOD_SUSPECT",
                        syns >= synFloodThreshold ? "CRITICAL" : "HIGH",
                        String.format("SYN Flood / 무응답 SYN 연속 주입 감지: %s → %s (SYN=%d, ACK=%d)",
                                ips[0], ips[1], syns, acks),
                        "SNIFFING_RULE",
                        ips[0], ips[1], null, 0.91));
            }
        }

        // 호스트 스윕 의심
        for (var e : discoveryTargetsBySrc.entrySet()) {
            int targets = e.getValue().size();
            if (targets >= 20) {
                out.add(new AnomalyEvent(
                        null, timestamp,
                        "HOST_SWEEP_SUSPECT",
                        "MEDIUM",
                        String.format("로컬 대역 호스트 일괄 탐색 의심: 출발지 %s 가 %d개 유니캐스트 호스트 탐색",
                                e.getKey(), targets),
                        "SNIFFING_RULE",
                        e.getKey(), null, null, 0.80));
            }
        }

        arpReplyByMac.clear();
        portsBySrcAndDst.clear();
        synOnlyBySrc.clear();
        ackBySrc.clear();
        discoveryTargetsBySrc.clear();
        craftedPacketsByKey.clear();
        return out;
    }

    public synchronized void reset() {
        knownArpTable.clear();
        immediateAlerts.clear();
        arpReplyByMac.clear();
        portsBySrcAndDst.clear();
        synOnlyBySrc.clear();
        ackBySrc.clear();
        discoveryTargetsBySrc.clear();
        craftedPacketsByKey.clear();
    }

    private static String detectCraftedHeaderReason(ParsedPacket pkt, String srcIp, String dstIp) {
        if (srcIp.equals(dstIp) && !isLoopback(srcIp)) {
            return "LAND 공격(출발지=목적지 IP)";
        }
        if (pkt.srcPort() == 0 || pkt.dstPort() == 0) {
            return "비정상 포트 0 패킷";
        }
        if ("TCP".equals(pkt.protocolType())) {
            boolean noFlags = !pkt.fin() && !pkt.syn() && !pkt.rst() && !pkt.psh() && !pkt.ack() && !pkt.urg();
            if (noFlags) {
                return "TCP NULL 스캔(플래그 없음)";
            }
            if (pkt.syn() && (pkt.fin() || pkt.rst())) {
                return "비정상 TCP 플래그(SYN+FIN/RST)";
            }
            if (pkt.fin() && pkt.psh() && pkt.urg() && !pkt.ack()) {
                return "TCP Xmas 스캔(FIN+PSH+URG)";
            }
        }
        return null;
    }

    private static boolean isLikelyServerResponse(int srcPort, int dstPort) {
        boolean srcService = (srcPort > 0 && srcPort < 1024) || WELL_KNOWN_SERVICE_PORTS.contains(srcPort);
        boolean dstEphemeral = dstPort >= 10240;
        return srcService && dstEphemeral;
    }

    private static boolean isValidArpHostIp(String ip) {
        return ip != null && !ip.isEmpty()
                && !"0.0.0.0".equals(ip)
                && !ip.startsWith("169.254.")
                && !ip.equals("255.255.255.255");
    }

    private static boolean isValidUnicastMac(String mac) {
        return mac != null && !mac.isEmpty()
                && !"00:00:00:00:00:00".equals(mac)
                && !"ff:ff:ff:ff:ff:ff".equals(mac);
    }

    private static boolean isLoopback(String ip) {
        return ip != null && (ip.startsWith("127.") || "::1".equals(ip) || "0:0:0:0:0:0:0:1".equals(ip));
    }

    private static boolean isMulticastOrBroadcast(String ip) {
        if (ip == null || ip.isEmpty()) return false;
        if ("255.255.255.255".equals(ip) || ip.endsWith(".255")) return true;
        String lower = ip.toLowerCase();
        if (lower.startsWith("ff") && lower.contains(":")) return true;
        int dot = ip.indexOf('.');
        if (dot > 0) {
            try {
                int firstOctet = Integer.parseInt(ip.substring(0, dot));
                return firstOctet >= 224 && firstOctet <= 239;
            } catch (NumberFormatException ignored) {
            }
        }
        return false;
    }
}
