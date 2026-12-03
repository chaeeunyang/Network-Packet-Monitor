package com.capstone.detection.model;

import com.capstone.detection.train.EvaluationResult;
import com.capstone.detection.feature.FeatureSet;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * 모델 정보 (models/model-metadata.json, GET /api/v1/model 응답).
 */
public record ModelMetadata(
        String version,
        Instant trainedAt,
        String algorithm,
        FeatureSet featureSet,
        int featureCount,
        List<String> features,
        List<String> classes,
        Map<String, String> params,
        EvaluationResult.Summary evaluation) {

    public boolean isDemo() {
        return version != null && version.startsWith("demo-");
    }

    public record SummaryView(
            String version,
            Instant trainedAt,
            String algorithm,
            FeatureSet featureSet,
            int featureCount,
            List<String> classes,
            EvaluationResult.Summary evaluation) {
    }

    public SummaryView summaryView() {
        return new SummaryView(version, trainedAt, algorithm, featureSet, featureCount, classes, evaluation);
    }
}
