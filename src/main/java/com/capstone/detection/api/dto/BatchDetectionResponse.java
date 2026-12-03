package com.capstone.detection.api.dto;

import com.capstone.detection.predict.CompatibilityReport;

import java.time.Instant;
import java.util.List;

/**
 * CSV 파일 업로드 또는 JSON 배치 탐지 요청에 대한 응답.
 */
public record BatchDetectionResponse(
        String batchId,
        String sourceName,
        Instant detectedAt,
        String modelVersion,
        boolean demoModel,
        double threshold,
        long imputedCells,
        double processingMillis,
        CompatibilityReport compatibility,
        DetectionSummary summary,
        String savedJsonPath,
        String savedCsvPath,
        int returnedPredictions,
        List<FlowPrediction> predictions) {
}
