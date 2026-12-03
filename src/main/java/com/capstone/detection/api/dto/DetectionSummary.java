package com.capstone.detection.api.dto;

import java.util.List;
import java.util.Map;

/**
 * 트래픽 탐지 집계 요약 (배치 단위 및 대시보드 전체 현황 공용).
 */
public record DetectionSummary(
        long totalFlows,
        long benignCount,
        long attackCount,
        double attackRatio,
        Map<String, Long> labelCounts,
        Map<String, Long> severityCounts,
        List<IpCount> topAttackSourceIps,
        List<PortCount> topTargetedPorts) {

    public record IpCount(String ip, long count) {
    }

    public record PortCount(int port, long count) {
    }
}
