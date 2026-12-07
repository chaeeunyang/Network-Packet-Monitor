package com.capstone.detection.monitor;

import smile.anomaly.IsolationForest;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;

/**
 * 윈도우 단위 트래픽 통계 기반 이상 탐지기.
 *
 * <ul>
 *   <li>Z-Score 급증 탐지: PPS_SPIKE, BPS_SPIKE (유휴 구간 미세 변동에 의한 오탐 방지를 위해 최소 절대 임계량 및 분산 하한 적용)</li>
 *   <li>Smile IsolationForest 비지도 이상치 탐지: ML_ANOMALY (단순 5% 분위수 상시 오탐 방지)</li>
 * </ul>
 */
public class WindowAnomalyDetector {

    private static final int MAX_HISTORY = 300;
    private static final int ML_MIN_SAMPLES = 30;
    private static final double CONTAMINATION = 0.01;

    /** 일상적인 웹 서핑·로컬 폴링 수준에서는 급증 경보를 울리지 않도록 하는 최소 절대 기준 */
    private static final double MIN_PPS_FOR_SPIKE = 350.0;
    private static final double MIN_BPS_FOR_SPIKE = 8_000_000.0; // 8 Mbps
    private static final double MIN_PPS_STD_FLOOR = 45.0;
    private static final double MIN_BPS_STD_FLOOR = 500_000.0;
    private static final double MIN_PPS_FOR_IF_ANOMALY = 300.0;

    private final int minBaselineSamples;
    private final double zScoreThreshold;
    private final Deque<double[]> history = new ArrayDeque<>(MAX_HISTORY);

    public WindowAnomalyDetector(int minBaselineSamples, double zScoreThreshold) {
        this.minBaselineSamples = Math.max(8, minBaselineSamples);
        this.zScoreThreshold = Math.max(3.5, zScoreThreshold);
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

        // 1. Z-Score 기반 PPS / BPS 급증 탐지 (절대 최소 트래픽 기준 + 표준편차 하한 적용)
        if (history.size() >= minBaselineSamples) {
            double[][] prev = history.toArray(double[][]::new);
            checkSpike(prev, 0, "PPS", features[0], MIN_PPS_FOR_SPIKE, MIN_PPS_STD_FLOOR, stats.timestamp(), events);
            checkSpike(prev, 1, "BPS", features[1], MIN_BPS_FOR_SPIKE, MIN_BPS_STD_FLOOR, stats.timestamp(), events);
        }

        // 2. Smile IsolationForest 기반 다변량 트래픽 볼륨 이상 탐지
        //    유휴/저트래픽 구간에서 상위 분위수만으로 매번 오탐이 뜨지 않도록 최소 볼륨 및 높은 이상점수 기준 적용
        if (history.size() >= ML_MIN_SAMPLES && stats.pps() >= MIN_PPS_FOR_IF_ANOMALY) {
            try {
                double[][] train = history.toArray(double[][]::new);
                IsolationForest model = IsolationForest.fit(train);
                double[] pastScores = model.score(train);
                Arrays.sort(pastScores);
                int qIdx = Math.min(pastScores.length - 1,
                        (int) Math.floor(pastScores.length * (1.0 - CONTAMINATION)));
                double threshold = Math.max(0.74, pastScores[qIdx] + 0.03);
                double currentScore = model.score(features);

                if (currentScore > threshold) {
                    events.add(new AnomalyEvent(
                            null,
                            stats.timestamp(),
                            "ML_ANOMALY",
                            currentScore > 0.82 ? "HIGH" : "MEDIUM",
                            String.format("Isolation Forest가 비정상 대량 트래픽 볼륨 패턴 감지 (이상점수=%.3f, 기준=%.3f, PPS=%.1f)",
                                    currentScore, threshold, stats.pps()),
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
                            double minAbsolute, double stdFloor,
                            String timestamp, List<AnomalyEvent> out) {
        if (current < minAbsolute) {
            return;
        }
        double sum = 0.0;
        for (double[] row : prev) sum += row[col];
        double mean = sum / prev.length;

        if (current < mean * 3.0) {
            return;
        }

        double sq = 0.0;
        for (double[] row : prev) {
            double d = row[col] - mean;
            sq += d * d;
        }
        double std = Math.max(Math.sqrt(sq / prev.length), stdFloor);
        double z = (current - mean) / std;
        if (z > zScoreThreshold) {
            out.add(new AnomalyEvent(
                    null,
                    timestamp,
                    metricName + "_SPIKE",
                    z > zScoreThreshold * 2.5 ? "CRITICAL" : "HIGH",
                    String.format("%s 급증 감지: 현재값=%.2f, 평균=%.2f (Z=%.2f)", metricName, current, mean, z),
                    "STATISTICAL",
                    null, null, null,
                    Math.min(0.99, Math.round((z / (z + 4.0)) * 10000.0) / 10000.0)));
        }
    }
}
