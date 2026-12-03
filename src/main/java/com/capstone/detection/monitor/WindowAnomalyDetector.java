package com.capstone.detection.monitor;

import smile.anomaly.IsolationForest;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;

/**
 * 윈도우 단위 트래픽 통계 기반 이상 탐지기 (팀 레포 anomaly_detector.py 의 Java 고도화 버전).
 *
 * <ul>
 *   <li>Z-Score 급증 탐지: PPS_SPIKE, BPS_SPIKE</li>
 *   <li>Smile IsolationForest 비지도 이상치 탐지: ML_ANOMALY</li>
 * </ul>
 */
public class WindowAnomalyDetector {

    private static final int MAX_HISTORY = 300;
    private static final int ML_MIN_SAMPLES = 30;
    private static final double CONTAMINATION = 0.05;

    private final int minBaselineSamples;
    private final double zScoreThreshold;
    private final Deque<double[]> history = new ArrayDeque<>(MAX_HISTORY);

    public WindowAnomalyDetector(int minBaselineSamples, double zScoreThreshold) {
        this.minBaselineSamples = Math.max(3, minBaselineSamples);
        this.zScoreThreshold = zScoreThreshold;
    }

    public synchronized List<AnomalyEvent> analyze(TrafficWindowStats stats) {
        double[] features = {
                stats.pps(),
                stats.bps(),
                stats.tcpCount(),
                stats.udpCount(),
                stats.icmpCount(),
                stats.otherCount()
        };

        List<AnomalyEvent> events = new ArrayList<>();

        // 1. Z-Score 기반 PPS / BPS 급증 탐지
        if (history.size() >= minBaselineSamples) {
            double[][] prev = history.toArray(double[][]::new);
            checkSpike(prev, 0, "PPS", features[0], stats.timestamp(), events);
            checkSpike(prev, 1, "BPS", features[1], stats.timestamp(), events);
        }

        // 2. Smile IsolationForest 기반 다변량 트래픽 패턴 이상 탐지
        if (history.size() >= ML_MIN_SAMPLES) {
            try {
                double[][] train = history.toArray(double[][]::new);
                IsolationForest model = IsolationForest.fit(train);
                double[] pastScores = model.score(train);
                Arrays.sort(pastScores);
                int qIdx = Math.min(pastScores.length - 1,
                        (int) Math.floor(pastScores.length * (1.0 - CONTAMINATION)));
                double threshold = Math.max(0.62, pastScores[qIdx]);
                double currentScore = model.score(features);

                if (currentScore > threshold) {
                    events.add(new AnomalyEvent(
                            null,
                            stats.timestamp(),
                            "ML_ANOMALY",
                            currentScore > 0.72 ? "HIGH" : "MEDIUM",
                            String.format("Isolation Forest가 비정상 트래픽 볼륨 패턴 감지 (이상점수=%.3f, 기준=%.3f)",
                                    currentScore, threshold),
                            "ISOLATION_FOREST",
                            null, null, null,
                            Math.round(currentScore * 10000.0) / 10000.0));
                }
            } catch (Exception ignored) {
                // 분산이 0인 초기 정적 구간에서는 스킵
            }
        }

        if (history.size() >= MAX_HISTORY) {
            history.removeFirst();
        }
        history.addLast(features);
        return events;
    }

    public synchronized int historySize() {
        return history.size();
    }

    public synchronized void reset() {
        history.clear();
    }

    private void checkSpike(double[][] prev, int col, String metricName, double current,
                            String timestamp, List<AnomalyEvent> out) {
        double sum = 0.0;
        for (double[] row : prev) sum += row[col];
        double mean = sum / prev.length;

        double sq = 0.0;
        for (double[] row : prev) {
            double d = row[col] - mean;
            sq += d * d;
        }
        double std = Math.sqrt(sq / prev.length);
        if (std <= 1e-9) {
            return;
        }
        double z = (current - mean) / std;
        if (z > zScoreThreshold) {
            out.add(new AnomalyEvent(
                    null,
                    timestamp,
                    metricName + "_SPIKE",
                    z > zScoreThreshold * 2 ? "CRITICAL" : "HIGH",
                    String.format("%s 급증 감지: 현재값=%.2f, 평균=%.2f (Z=%.2f)", metricName, current, mean, z),
                    "STATISTICAL",
                    null, null, null,
                    Math.min(0.99, Math.round((z / (z + 3.0)) * 10000.0) / 10000.0)));
        }
    }
}
