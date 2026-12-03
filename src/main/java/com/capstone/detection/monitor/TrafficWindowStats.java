package com.capstone.detection.monitor;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * 일정 시간 윈도우(기본 10초) 동안 수집된 로컬 네트워크 트래픽 통계.
 * 팀 레포(Network-Packet-Monitor)의 traffic_stats 스키마와 호환되면서 ARP/Flow 지표를 추가로 제공한다.
 */
public record TrafficWindowStats(
        Long id,
        String timestamp,
        @JsonProperty("packet_count") long packetCount,
        @JsonProperty("byte_count") long byteCount,
        double pps,
        double bps,
        @JsonProperty("tcp_count") long tcpCount,
        @JsonProperty("udp_count") long udpCount,
        @JsonProperty("icmp_count") long icmpCount,
        @JsonProperty("arp_count") long arpCount,
        @JsonProperty("other_count") long otherCount,
        @JsonProperty("active_flows") int activeFlows,
        @JsonProperty("completed_flows") int completedFlows) {
}
