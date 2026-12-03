package com.capstone.detection.monitor;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * 실시간 탐지된 이상 징후 이벤트 (통계 급증 + 스니핑/정찰 의심 규칙 + CICIDS2017 ML Flow 탐지 통합).
 */
public record AnomalyEvent(
        Long id,
        String timestamp,
        @JsonProperty("anomaly_type") String anomalyType,
        String severity,
        String description,
        String source,
        @JsonProperty("src_ip") String srcIp,
        @JsonProperty("dst_ip") String dstIp,
        @JsonProperty("dst_port") Integer dstPort,
        Double confidence) {
}
