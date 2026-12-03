package com.capstone.detection.api.dto;

import com.capstone.detection.monitor.AnomalyEvent;

import java.util.List;
import java.util.Map;

/**
 * PCAP 파일 업로드 분석 응답 (패킷 통계 + 스니핑 규칙 탐지 + CICIDS2017 Flow ML 탐지 결과 통합).
 */
public record PcapAnalysisResponse(
        String sourceName,
        long parsedPackets,
        long assembledFlows,
        Map<String, Long> protocolCounts,
        List<AnomalyEvent> sniffingAndRuleAlerts,
        BatchDetectionResponse flowDetection) {
}
