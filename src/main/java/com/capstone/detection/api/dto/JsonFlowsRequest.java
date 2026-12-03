package com.capstone.detection.api.dto;

import jakarta.validation.constraints.NotEmpty;

import java.util.List;
import java.util.Map;

/**
 * 실시간/소량 Flow 를 JSON 으로 직접 전달해 탐지할 때 사용하는 요청 바디.
 *
 * <p>각 Map 의 키는 CICIDS2017 표준 컬럼명("Flow Duration", "Total Fwd Packets" 등)이나
 * CICFlowMeter 별칭("src_ip", "dst_port", "tot_fwd_pkts", "flow_byts_s" 등) 모두 허용한다.</p>
 */
public record JsonFlowsRequest(
        String sourceName,
        Double threshold,
        @NotEmpty(message = "flows 목록이 비어 있습니다.")
        List<Map<String, Object>> flows) {
}
