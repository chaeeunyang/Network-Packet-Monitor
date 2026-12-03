package com.capstone.detection.train;

import com.capstone.detection.feature.FeatureSet;

import java.nio.file.Path;

/**
 * 학습 실행 옵션 (명령줄 인자로 지정).
 *
 * @param data               CICIDS2017 CSV 파일 또는 폴더 (.csv / .csv.gz)
 * @param mode               ALL / SELECTED / COMPARE (둘 다 학습 후 성능 비교)
 * @param trees              Random Forest 트리 개수
 * @param maxDepth           트리 최대 깊이
 * @param maxNodes           트리당 최대 리프 노드 수
 * @param nodeSize           리프 노드 최소 표본 수
 * @param subsample          트리별 샘플링 비율 (1.0 = 복원추출 bootstrap)
 * @param maxTrainPerClass   학습 데이터에서 클래스당 최대 표본 수 (0 = 제한 없음). 평가 데이터는 줄이지 않음
 * @param testRatio          평가 데이터 비율
 * @param benignSampleRatio  CSV 를 읽을 때 BENIGN 행을 남길 비율 (메모리 절약용)
 * @param useDestinationPort Destination Port 를 특징으로 쓸지 여부
 * @param seed               난수 시드 (재현성)
 * @param modelDir           모델 저장 폴더
 * @param reportDir          리포트 저장 폴더
 */
public record TrainingOptions(
        Path data,
        Mode mode,
        int trees,
        int maxDepth,
        int maxNodes,
        int nodeSize,
        double subsample,
        int maxTrainPerClass,
        double testRatio,
        double benignSampleRatio,
        boolean useDestinationPort,
        long seed,
        Path modelDir,
        Path reportDir) {

    public enum Mode {
        ALL, SELECTED, COMPARE;

        FeatureSet[] featureSets() {
            return switch (this) {
                case ALL -> new FeatureSet[]{FeatureSet.ALL};
                case SELECTED -> new FeatureSet[]{FeatureSet.SELECTED};
                case COMPARE -> new FeatureSet[]{FeatureSet.ALL, FeatureSet.SELECTED};
            };
        }
    }
}
