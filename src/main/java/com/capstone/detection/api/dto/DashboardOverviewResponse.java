package com.capstone.detection.api.dto;

import com.capstone.detection.capture.CaptureStatus;
import com.capstone.detection.model.ModelMetadata;
import com.capstone.detection.monitor.AnomalyEvent;
import com.capstone.detection.monitor.TrafficWindowStats;

import java.time.Instant;
import java.util.List;

/**
 * 대시보드 메인 화면이 한 번의 호출로 전체 현황(수집 상태 + 실시간 트래픽 + 이상 징후 + ML 탐지 통계)을 그릴 수 있는 통합 응답.
 */
public record DashboardOverviewResponse(
        Instant serverTime,
        boolean modelReady,
        boolean demoModel,
        String modelVersion,
        CaptureStatus captureStatus,
        ModelMetadata.SummaryView modelSummary,
        DetectionSummary trafficSummary,
        List<TrafficWindowStats> recentTrafficWindows,
        List<AnomalyEvent> recentAnomalies,
        List<BatchInfo> recentBatches,
        List<FlowPrediction> recentAlerts) {
}
