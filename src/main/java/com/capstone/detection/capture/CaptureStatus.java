package com.capstone.detection.capture;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.time.Instant;

/**
 * 실시간 패킷 수집 상태 응답.
 * 팀 레포(/status)의 snake_case 키와 호환되도록 @JsonProperty 를 함께 지정한다.
 */
public record CaptureStatus(
        boolean running,
        @JsonProperty("interface") String interfaceName,
        boolean promiscuous,
        @JsonProperty("npcap_available") boolean npcapAvailable,
        @JsonProperty("capture_error") String captureError,
        @JsonProperty("total_packets") long totalPackets,
        @JsonProperty("total_flows") long totalFlows,
        @JsonProperty("total_anomalies") long totalAnomalies,
        @JsonProperty("active_flows") int activeFlows,
        @JsonProperty("started_at") Instant startedAt) {
}
