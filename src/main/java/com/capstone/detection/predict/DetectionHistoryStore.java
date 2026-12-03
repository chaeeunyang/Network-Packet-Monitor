package com.capstone.detection.predict;

import com.capstone.detection.api.dto.BatchDetectionResponse;
import com.capstone.detection.api.dto.BatchInfo;
import com.capstone.detection.api.dto.DetectionSummary;
import com.capstone.detection.api.dto.FlowPrediction;
import com.capstone.detection.api.dto.PagedResponse;
import com.capstone.detection.config.DetectionProperties;
import org.springframework.stereotype.Component;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 대시보드 조회를 위해 최근 탐지 결과와 누적 통계를 메모리에 보관한다.
 */
@Component
public class DetectionHistoryStore {

    private final int maxResults;
    private final int maxBatches;

    /** 최신 항목이 앞에 오도록 저장 */
    private final Deque<FlowPrediction> recentPredictions = new ArrayDeque<>();
    private final Deque<BatchInfo> recentBatches = new ArrayDeque<>();
    private final Map<String, BatchDetectionResponse> batchDetails = new LinkedHashMap<>();

    private long totalFlows;
    private long benignCount;
    private long attackCount;
    private final Map<String, Long> labelCounts = new LinkedHashMap<>();
    private final Map<String, Long> severityCounts = new LinkedHashMap<>();
    private final Map<String, Long> attackSrcIps = new HashMap<>();
    private final Map<Integer, Long> attackDstPorts = new HashMap<>();

    public DetectionHistoryStore(DetectionProperties properties) {
        this.maxResults = Math.max(100, properties.getRecentResultCapacity());
        this.maxBatches = Math.max(10, properties.getRecentBatchCapacity());
    }

    public synchronized void record(BatchDetectionResponse batch, List<FlowPrediction> allPredictions) {
        BatchInfo info = new BatchInfo(
                batch.batchId(),
                batch.sourceName(),
                batch.detectedAt(),
                batch.modelVersion(),
                batch.summary().totalFlows(),
                batch.summary().benignCount(),
                batch.summary().attackCount(),
                batch.summary().attackRatio(),
                batch.processingMillis(),
                batch.savedJsonPath(),
                batch.savedCsvPath());

        recentBatches.addFirst(info);
        batchDetails.put(batch.batchId(), batch);
        while (recentBatches.size() > maxBatches) {
            BatchInfo removed = recentBatches.removeLast();
            batchDetails.remove(removed.batchId());
        }

        // 최신 Flow 가 먼저 조회되도록 역순으로 앞쪽에 삽입
        for (FlowPrediction p : allPredictions) {
            totalFlows++;
            if (p.isAttack()) {
                attackCount++;
                if (p.srcIp() != null && !p.srcIp().isBlank()) {
                    attackSrcIps.merge(p.srcIp(), 1L, Long::sum);
                }
                if (p.dstPort() != null && p.dstPort() >= 0) {
                    attackDstPorts.merge(p.dstPort(), 1L, Long::sum);
                }
            } else {
                benignCount++;
            }
            labelCounts.merge(p.predictedLabel(), 1L, Long::sum);
            severityCounts.merge(p.severity(), 1L, Long::sum);
        }

        // 리스트의 마지막 Flow 가 가장 최근 항목처럼 보이도록 처리
        for (int i = 0; i < allPredictions.size(); i++) {
            recentPredictions.addFirst(allPredictions.get(i));
            if (recentPredictions.size() > maxResults) {
                recentPredictions.removeLast();
            }
        }
    }

    public synchronized DetectionSummary overallSummary() {
        return buildSummary(totalFlows, benignCount, attackCount, labelCounts, severityCounts,
                attackSrcIps, attackDstPorts);
    }

    public synchronized List<BatchInfo> listBatches(int limit) {
        return recentBatches.stream().limit(Math.max(1, limit)).toList();
    }

    public synchronized BatchDetectionResponse getBatch(String batchId) {
        return batchDetails.get(batchId);
    }

    public synchronized List<FlowPrediction> recentAlerts(int limit) {
        return recentPredictions.stream()
                .filter(FlowPrediction::isAttack)
                .limit(Math.max(1, limit))
                .toList();
    }

    public synchronized PagedResponse<FlowPrediction> query(
            Boolean onlyAttack,
            String label,
            String severity,
            String srcIp,
            String dstIp,
            String batchId,
            int page,
            int size) {

        int safePage = Math.max(0, page);
        int safeSize = Math.clamp(size, 1, 1000);
        String labelNorm = norm(label);
        String sevNorm = norm(severity);
        String srcNorm = norm(srcIp);
        String dstNorm = norm(dstIp);
        String batchNorm = norm(batchId);

        List<FlowPrediction> filtered = new ArrayList<>();
        for (FlowPrediction p : recentPredictions) {
            if (onlyAttack != null && p.isAttack() != onlyAttack) continue;
            if (labelNorm != null && !p.predictedLabel().toLowerCase(Locale.ROOT).equals(labelNorm)) continue;
            if (sevNorm != null && !p.severity().toLowerCase(Locale.ROOT).equals(sevNorm)) continue;
            if (srcNorm != null && (p.srcIp() == null || !p.srcIp().toLowerCase(Locale.ROOT).contains(srcNorm))) continue;
            if (dstNorm != null && (p.dstIp() == null || !p.dstIp().toLowerCase(Locale.ROOT).contains(dstNorm))) continue;
            if (batchNorm != null && !p.batchId().toLowerCase(Locale.ROOT).equals(batchNorm)) continue;
            filtered.add(p);
        }

        long total = filtered.size();
        int totalPages = total == 0 ? 0 : (int) ((total + safeSize - 1) / safeSize);
        int from = Math.min(safePage * safeSize, filtered.size());
        int to = Math.min(from + safeSize, filtered.size());
        return new PagedResponse<>(safePage, safeSize, total, totalPages, filtered.subList(from, to));
    }

    public synchronized void clear() {
        recentPredictions.clear();
        recentBatches.clear();
        batchDetails.clear();
        totalFlows = 0;
        benignCount = 0;
        attackCount = 0;
        labelCounts.clear();
        severityCounts.clear();
        attackSrcIps.clear();
        attackDstPorts.clear();
    }

    public static DetectionSummary summarizePredictions(List<FlowPrediction> predictions) {
        long benign = 0, attack = 0;
        Map<String, Long> labels = new LinkedHashMap<>();
        Map<String, Long> severities = new LinkedHashMap<>();
        Map<String, Long> srcIps = new HashMap<>();
        Map<Integer, Long> dstPorts = new HashMap<>();

        for (FlowPrediction p : predictions) {
            if (p.isAttack()) {
                attack++;
                if (p.srcIp() != null && !p.srcIp().isBlank()) {
                    srcIps.merge(p.srcIp(), 1L, Long::sum);
                }
                if (p.dstPort() != null && p.dstPort() >= 0) {
                    dstPorts.merge(p.dstPort(), 1L, Long::sum);
                }
            } else {
                benign++;
            }
            labels.merge(p.predictedLabel(), 1L, Long::sum);
            severities.merge(p.severity(), 1L, Long::sum);
        }
        return buildSummary(predictions.size(), benign, attack, labels, severities, srcIps, dstPorts);
    }

    private static DetectionSummary buildSummary(
            long total, long benign, long attack,
            Map<String, Long> labels, Map<String, Long> severities,
            Map<String, Long> srcIps, Map<Integer, Long> dstPorts) {

        List<DetectionSummary.IpCount> topIps = srcIps.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue(Comparator.reverseOrder())
                        .thenComparing(Map.Entry::getKey))
                .limit(10)
                .map(e -> new DetectionSummary.IpCount(e.getKey(), e.getValue()))
                .toList();

        List<DetectionSummary.PortCount> topPorts = dstPorts.entrySet().stream()
                .sorted(Map.Entry.<Integer, Long>comparingByValue(Comparator.reverseOrder())
                        .thenComparing(Map.Entry::getKey))
                .limit(10)
                .map(e -> new DetectionSummary.PortCount(e.getKey(), e.getValue()))
                .toList();

        return new DetectionSummary(
                total, benign, attack,
                total == 0 ? 0.0 : (double) attack / total,
                new LinkedHashMap<>(labels),
                new LinkedHashMap<>(severities),
                topIps,
                topPorts);
    }

    private static String norm(String s) {
        if (s == null || s.isBlank()) return null;
        return s.strip().toLowerCase(Locale.ROOT);
    }
}
