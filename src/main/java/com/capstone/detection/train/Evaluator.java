package com.capstone.detection.train;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * 정확도, 정밀도, 재현율, F1-score, 혼동행렬, 이진(정상/공격) 지표 계산.
 */
public final class Evaluator {

    private Evaluator() {
    }

    /**
     * @param yTrue       실제 클래스 인덱스
     * @param yPred       예측 클래스 인덱스
     * @param attackProb  각 행의 공격 확률 (1 - P(BENIGN))
     * @param classes     클래스 이름
     * @param benignIndex BENIGN 클래스 인덱스
     */
    public static EvaluationResult evaluate(int[] yTrue, int[] yPred, double[] attackProb,
                                            List<String> classes, int benignIndex) {
        int k = classes.size();
        long[][] cm = new long[k][k];
        for (int i = 0; i < yTrue.length; i++) {
            cm[yTrue[i]][yPred[i]]++;
        }

        long n = yTrue.length;
        long correct = 0;
        for (int c = 0; c < k; c++) {
            correct += cm[c][c];
        }

        List<EvaluationResult.ClassMetrics> perClass = new ArrayList<>();
        double sumP = 0, sumR = 0, sumF = 0, weightedF = 0;
        int counted = 0;
        for (int c = 0; c < k; c++) {
            long tp = cm[c][c];
            long support = 0, predicted = 0;
            for (int j = 0; j < k; j++) {
                support += cm[c][j];
                predicted += cm[j][c];
            }
            double p = predicted == 0 ? 0 : (double) tp / predicted;
            double r = support == 0 ? 0 : (double) tp / support;
            double f = (p + r) == 0 ? 0 : 2 * p * r / (p + r);
            perClass.add(new EvaluationResult.ClassMetrics(classes.get(c), p, r, f, support));
            if (support > 0) {
                sumP += p;
                sumR += r;
                sumF += f;
                counted++;
                weightedF += f * support;
            }
        }

        // 이진 지표: BENIGN 이외는 모두 공격
        long tp = 0, fp = 0, tn = 0, fn = 0;
        boolean[] isAttack = new boolean[yTrue.length];
        for (int i = 0; i < yTrue.length; i++) {
            boolean actual = yTrue[i] != benignIndex;
            boolean predicted = yPred[i] != benignIndex;
            isAttack[i] = actual;
            if (actual && predicted) tp++;
            else if (!actual && predicted) fp++;
            else if (!actual) tn++;
            else fn++;
        }
        double bp = (tp + fp) == 0 ? 0 : (double) tp / (tp + fp);
        double br = (tp + fn) == 0 ? 0 : (double) tp / (tp + fn);
        double bf = (bp + br) == 0 ? 0 : 2 * bp * br / (bp + br);
        double fpr = (fp + tn) == 0 ? 0 : (double) fp / (fp + tn);
        double auc = rocAuc(isAttack, attackProb);

        EvaluationResult.BinaryMetrics binary = new EvaluationResult.BinaryMetrics(
                n == 0 ? 0 : (double) (tp + tn) / n, bp, br, bf, fpr, auc, tp, fp, tn, fn);

        return new EvaluationResult(
                List.copyOf(classes), n,
                n == 0 ? 0 : (double) correct / n,
                counted == 0 ? 0 : sumP / counted,
                counted == 0 ? 0 : sumR / counted,
                counted == 0 ? 0 : sumF / counted,
                n == 0 ? 0 : weightedF / n,
                perClass, cm, binary);
    }

    /** 순위 기반 ROC-AUC (동점은 평균 순위) */
    static double rocAuc(boolean[] positive, double[] score) {
        int n = score.length;
        long pos = 0;
        for (boolean b : positive) {
            if (b) pos++;
        }
        long neg = n - pos;
        if (pos == 0 || neg == 0) {
            return Double.NaN;
        }
        Integer[] order = new Integer[n];
        for (int i = 0; i < n; i++) order[i] = i;
        Arrays.sort(order, (a, b) -> Double.compare(score[a], score[b]));
        double rankSumPos = 0;
        int i = 0;
        while (i < n) {
            int j = i;
            while (j + 1 < n && score[order[j + 1]] == score[order[i]]) j++;
            double avgRank = (i + j) / 2.0 + 1.0;
            for (int t = i; t <= j; t++) {
                if (positive[order[t]]) rankSumPos += avgRank;
            }
            i = j + 1;
        }
        return (rankSumPos - pos * (pos + 1) / 2.0) / ((double) pos * neg);
    }
}
