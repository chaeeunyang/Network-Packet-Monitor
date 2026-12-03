package com.capstone.detection.predict;

import java.util.List;
import java.util.Map;

/**
 * 입력 CSV 컬럼과 모델이 요구하는 Feature 간의 호환성 점검 결과.
 *
 * @param totalCsvColumns    입력 CSV 의 전체 컬럼 수
 * @param requiredFeatures   모델이 사용하는 Feature 수
 * @param matchedFeatures    매핑된 Feature 수
 * @param columnMapping      원본 컬럼명 -> 매핑된 표준 이름
 * @param missingFeatures    CSV 에 없어서 학습 중앙값(median)으로 대체된 Feature 목록
 * @param unmappedColumns    표준 이름에 매핑되지 않은 CSV 컬럼 목록
 * @param detectedIdColumns  감지된 식별용 컬럼(IP/Port/Timestamp 등)
 * @param compatible         주요 Feature 의 70% 이상이 매핑되었는지 여부
 */
public record CompatibilityReport(
        int totalCsvColumns,
        int requiredFeatures,
        int matchedFeatures,
        double matchRatio,
        boolean compatible,
        Map<String, String> columnMapping,
        List<String> missingFeatures,
        List<String> unmappedColumns,
        List<String> detectedIdColumns) {
}
