package com.capstone.detection.train;

import java.util.List;

/**
 * 모델 평가 결과.
 *
 * @param classes         클래스 이름 (confusionMatrix 의 행/열 순서)
 * @param testSize        평가 데이터 수
 * @param accuracy        정확도
 * @param macroPrecision  클래스별 정밀도 평균
 * @param macroRecall     클래스별 재현율 평균
 * @param macroF1         클래스별 F1 평균 (불균형 데이터에서 핵심 지표)
 * @param weightedF1      표본 수 가중 F1
 * @param perClass        클래스별 지표
 * @param confusionMatrix 혼동행렬 [실제][예측]
 * @param binary          정상 vs 공격 이진 지표
 */
public record EvaluationResult(
        List<String> classes,
        long testSize,
        double accuracy,
        double macroPrecision,
        double macroRecall,
        double macroF1,
        double weightedF1,
        List<ClassMetrics> perClass,
        long[][] confusionMatrix,
        BinaryMetrics binary) {

    public record ClassMetrics(String label, double precision, double recall, double f1, long support) {
    }

    /**
     * 정상(BENIGN) vs 공격 이진 분류 지표.
     *
     * @param precision         공격이라고 판정한 것 중 실제 공격 비율
     * @param recall            실제 공격 중 탐지한 비율 (Detection Rate)
     * @param falsePositiveRate 정상 트래픽을 공격으로 잘못 판정한 비율 (오탐률)
     * @param rocAuc            공격 확률 기준 ROC-AUC
     */
    public record BinaryMetrics(
            double accuracy,
            double precision,
            double recall,
            double f1,
            double falsePositiveRate,
            double rocAuc,
            long truePositive,
            long falsePositive,
            long trueNegative,
            long falseNegative) {
    }

    /** 메타데이터/API 용 요약 */
    public record Summary(
            long testSize,
            double accuracy,
            double macroPrecision,
            double macroRecall,
            double macroF1,
            double weightedF1,
            double binaryPrecision,
            double binaryRecall,
            double binaryF1,
            double falsePositiveRate,
            double rocAuc) {
    }

    public Summary summary() {
        return new Summary(testSize, accuracy, macroPrecision, macroRecall, macroF1, weightedF1,
                binary.precision(), binary.recall(), binary.f1(), binary.falsePositiveRate(), binary.rocAuc());
    }
}
