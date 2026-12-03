package com.capstone.detection.api.dto;

import java.time.Instant;
import java.util.Map;

/**
 * 개별 Flow 에 대한 침입 탐지 예측 결과 (대시보드 전달용).
 */
public record FlowPrediction(
        long index,
        String batchId,
        Instant detectedAt,
        String flowId,
        String timestamp,
        String srcIp,
        Integer srcPort,
        String dstIp,
        Integer dstPort,
        Integer protocol,
        boolean isAttack,
        String verdict,
        String predictedLabel,
        String actualLabel,
        String severity,
        double confidence,
        double attackProbability,
        Map<String, Double> probabilities,
        Double flowDuration,
        Double flowBytesPerSec,
        Double flowPacketsPerSec) {
}
