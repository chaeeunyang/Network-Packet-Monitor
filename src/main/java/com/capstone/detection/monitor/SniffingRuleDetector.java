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
 *   <li>ARP_SPOOFING_SUSPECT: 동일 IP에 대한 MAC 주소 변조 또는 비정상 다량 ARP 응답 (MITM 패킷 스니핑 징후)</li>
 *   <li>PORT_SCAN_SUSPECT   : 단일 출발지 IP가 짧은 시간 내 다수 목적지 포트를 탐색</li>
 *   <li>SYN_FLOOD_SUSPECT   : 단일 출발지 IP가 대량의 SYN 패킷을 응답 없이 전송</li>
 *   <li>HOST_SWEEP_SUSPECT  : 단일 출발지 IP가 로컬 서브넷 다수 호스트를 연속 탐색 (ARP/ICMP/mDNS/NBNS)</li>
 * </ul>
 */
public class SniffingRuleDetector {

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
    private final List<PendingAlert> immediateAlerts = new ArrayList<>();

    private record PendingAlert(String type, String severity, String description, String srcIp, String dstIp) {
    }

    public SniffingRuleDetector(int portScanThreshold, int synFloodThreshold) {
        this.portScanThreshold = Math.max(5, portScanThreshold);
        this.synFloodThreshold = Math.max(20, synFloodThreshold);
    }

    public synchronized void observe(ParsedPacket pkt) {
        // 1. ARP 스푸핑 / MITM 스니핑 징후 감시
        if ("ARP".equals(pkt.protocolType()) && pkt.arpReply()
                && pkt.arpSenderIp() != null && pkt.arpSenderMac() != null) {
            String ip = pkt.arpSenderIp();
            String mac = pkt.arpSenderMac().toLowerCase();
            if (!"0.0.0.0".equals(ip)) {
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
            }
            arpReplyByMac.merge(mac + "|" + ip, 1L, Long::sum);
        }

        if (pkt.srcIp() == null || pkt.dstIp() == null) {
            return;
        }

        // 2. 포트 스캔 및 SYN Flood 추적
        if ("TCP".equals(pkt.protocolType()) || "UDP".equals(pkt.protocolType())) {
            if (pkt.dstPort() > 0) {
                String pair = pkt.srcIp() + "->" + pkt.dstIp();
                portsBySrcAndDst.computeIfAbsent(pair, k -> new HashSet<>()).add(pkt.dstPort());
            }
        }
        if ("TCP".equals(pkt.protocolType())) {
            if (pkt.syn() && !pkt.ack()) {
                synOnlyBySrc.merge(pkt.srcIp() + "->" + pkt.dstIp(), 1L, Long::sum);
            } else if (pkt.ack()) {
                ackBySrc.merge(pkt.srcIp() + "->" + pkt.dstIp(), 1L, Long::sum);
            }
        }

        // 3. 로컬 네트워크 호스트 탐색(ICMP / LLMNR 5355 / mDNS 5353 / NetBIOS 137) 추적
        if ("ICMP".equals(pkt.protocolType())
                || pkt.dstPort() == 5355 || pkt.dstPort() == 5353 || pkt.dstPort() == 137) {
            discoveryTargetsBySrc.computeIfAbsent(pkt.srcIp(), k -> new HashSet<>()).add(pkt.dstIp());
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
            if (e.getValue() >= 20) {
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

        // 포트 스캔 의심
        for (var e : portsBySrcAndDst.entrySet()) {
            int distinctPorts = e.getValue().size();
            if (distinctPorts >= portScanThreshold) {
                String[] ips = e.getKey().split("->", 2);
                out.add(new AnomalyEvent(
                        null, timestamp,
                        "PORT_SCAN_SUSPECT",
                        distinctPorts >= portScanThreshold * 3 ? "CRITICAL" : "HIGH",
                        String.format("단시간 다수 포트 접근 감지: %s → %s (%d개 포트 탐색)",
                                ips[0], ips[1], distinctPorts),
                        "SNIFFING_RULE",
                        ips[0], ips[1], null, 0.90));
            }
        }

        // SYN Flood 의심
        for (var e : synOnlyBySrc.entrySet()) {
            long syns = e.getValue();
            long acks = ackBySrc.getOrDefault(e.getKey(), 0L);
            if (syns >= synFloodThreshold && syns > acks * 3) {
                String[] ips = e.getKey().split("->", 2);
                out.add(new AnomalyEvent(
                        null, timestamp,
                        "SYN_FLOOD_SUSPECT",
                        "HIGH",
                        String.format("SYN Flood 의심 트래픽: %s → %s (SYN=%d, ACK=%d)",
                                ips[0], ips[1], syns, acks),
                        "SNIFFING_RULE",
                        ips[0], ips[1], null, 0.87));
            }
        }

        // 호스트 스윕 의심
        for (var e : discoveryTargetsBySrc.entrySet()) {
            int targets = e.getValue().size();
            if (targets >= 15) {
                out.add(new AnomalyEvent(
                        null, timestamp,
                        "HOST_SWEEP_SUSPECT",
                        "MEDIUM",
                        String.format("로컬 대역 호스트 일괄 탐색 의심: 출발지 %s 가 %d개 호스트에 탐색 패킷 전송",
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
    }
}
