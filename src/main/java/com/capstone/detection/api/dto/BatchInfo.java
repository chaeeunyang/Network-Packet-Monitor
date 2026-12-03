package com.capstone.detection.api.dto;

import java.time.Instant;

/**
 * 배치 요약 정보 (대시보드 최근 업로드/탐지 이력 목록용).
 */
public record BatchInfo(
        String batchId,
        String sourceName,
        Instant detectedAt,
        String modelVersion,
        long totalFlows,
        long benignCount,
        long attackCount,
        double attackRatio,
        double processingMillis,
        String savedJsonPath,
        String savedCsvPath) {
}
