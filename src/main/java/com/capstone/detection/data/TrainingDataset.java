package com.capstone.detection.data;

import java.util.List;
import java.util.Map;

/**
 * 정제된 학습 데이터.
 *
 * @param featureNames 특징 이름 (x 의 열 순서)
 * @param x            특징 값 [행][열]
 * @param y            라벨 인덱스 (classNames 의 위치)
 * @param classNames   그룹 라벨 이름 (BENIGN 이 항상 0번)
 * @param quality      데이터 정제 과정 통계
 */
public record TrainingDataset(
        List<String> featureNames,
        float[][] x,
        int[] y,
        List<String> classNames,
        DataQualityReport quality) {

    public int size() {
        return y.length;
    }

    /**
     * 정제 과정 통계 (리포트용).
     */
    public record DataQualityReport(
            List<String> files,
            long totalRows,
            long missingLabelRows,
            long invalidValueRows,
            long duplicateRows,
            long benignSampledOutRows,
            long finalRows,
            Map<String, Long> rawLabelCounts,
            Map<String, Long> groupedLabelCounts,
            List<String> missingFeatures) {
    }
}
