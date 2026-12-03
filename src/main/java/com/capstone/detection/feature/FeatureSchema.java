package com.capstone.detection.feature;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * CICIDS2017 컬럼 정의와 CICFlowMeter 버전별 컬럼명 매핑.
 *
 * <p>CICIDS2017 MachineLearningCSV 의 컬럼명을 "표준 이름"으로 사용한다.
 * 실시간 수집 데이터는 CICFlowMeter 버전(Java 4.0 / Python cicflowmeter / CSE-CIC-IDS2018)에 따라
 * 컬럼명이 다르므로, 소문자+영숫자만 남긴 키로 정규화한 뒤 별칭(alias) 테이블로 표준 이름에 매핑한다.</p>
 */
public final class FeatureSchema {

    private FeatureSchema() {
    }

    public static final String LABEL = "Label";
    public static final String DUPLICATE_FWD_HEADER = "Fwd Header Length.1";
    public static final String DESTINATION_PORT = "Destination Port";

    /** CICIDS2017 MachineLearningCSV 의 78개 특징 컬럼 (원본 순서) */
    public static final List<String> CICIDS2017_FEATURES = List.of(
            "Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
            "Total Length of Fwd Packets", "Total Length of Bwd Packets",
            "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean", "Fwd Packet Length Std",
            "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean", "Bwd Packet Length Std",
            "Flow Bytes/s", "Flow Packets/s",
            "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
            "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
            "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
            "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags",
            "Fwd Header Length", "Bwd Header Length", "Fwd Packets/s", "Bwd Packets/s",
            "Min Packet Length", "Max Packet Length", "Packet Length Mean", "Packet Length Std",
            "Packet Length Variance",
            "FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count",
            "URG Flag Count", "CWE Flag Count", "ECE Flag Count",
            "Down/Up Ratio", "Average Packet Size", "Avg Fwd Segment Size", "Avg Bwd Segment Size",
            DUPLICATE_FWD_HEADER,
            "Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate",
            "Bwd Avg Bytes/Bulk", "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate",
            "Subflow Fwd Packets", "Subflow Fwd Bytes", "Subflow Bwd Packets", "Subflow Bwd Bytes",
            "Init_Win_bytes_forward", "Init_Win_bytes_backward", "act_data_pkt_fwd", "min_seg_size_forward",
            "Active Mean", "Active Std", "Active Max", "Active Min",
            "Idle Mean", "Idle Std", "Idle Max", "Idle Min"
    );

    /** 식별용 컬럼 (학습에는 사용하지 않고 탐지 결과에 그대로 전달) */
    public static final String FLOW_ID = "Flow ID";
    public static final String TIMESTAMP = "Timestamp";
    public static final String SOURCE_IP = "Source IP";
    public static final String SOURCE_PORT = "Source Port";
    public static final String DESTINATION_IP = "Destination IP";
    public static final String PROTOCOL = "Protocol";

    public static final List<String> ID_COLUMNS = List.of(
            FLOW_ID, TIMESTAMP, SOURCE_IP, SOURCE_PORT, DESTINATION_IP, DESTINATION_PORT, PROTOCOL);

    /**
     * Packet Analysis 단계(06_Feature_선별_분석.xlsx)에서 "제외 후보"로 분류된 16개 Feature.
     * 상수 Feature 8개 + 다른 Feature 와 완전히 중복되는 Feature.
     */
    public static final Set<String> PACKET_ANALYSIS_EXCLUDE_CANDIDATES = Collections.unmodifiableSet(new LinkedHashSet<>(List.of(
            DUPLICATE_FWD_HEADER,
            "Subflow Fwd Packets", "Subflow Bwd Packets",
            "SYN Flag Count", "ECE Flag Count", "RST Flag Count", "CWE Flag Count",
            "Fwd URG Flags", "Bwd PSH Flags", "Bwd URG Flags",
            "Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate",
            "Bwd Avg Bytes/Bulk", "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate"
    )));

    /** 정규화 키 -> 표준 이름 */
    private static final Map<String, String> ALIASES = new HashMap<>();

    static {
        for (String f : CICIDS2017_FEATURES) {
            ALIASES.put(normalize(f), f);
        }
        for (String id : ID_COLUMNS) {
            ALIASES.put(normalize(id), id);
        }
        ALIASES.put(normalize(LABEL), LABEL);

        // 식별 컬럼 (Java CICFlowMeter-4.0 / Python cicflowmeter)
        alias(SOURCE_IP, "Src IP", "src_ip");
        alias(SOURCE_PORT, "Src Port", "src_port");
        alias(DESTINATION_IP, "Dst IP", "dst_ip");
        alias(DESTINATION_PORT, "Dst Port", "dst_port");

        // Python cicflowmeter / CSE-CIC-IDS2018 / Java CICFlowMeter-4.0 컬럼명
        alias("Total Fwd Packets", "tot_fwd_pkts", "Total Fwd Packet", "Tot Fwd Pkts");
        alias("Total Backward Packets", "tot_bwd_pkts", "Total Bwd packets", "Tot Bwd Pkts");
        alias("Total Length of Fwd Packets", "totlen_fwd_pkts", "Total Length of Fwd Packet", "TotLen Fwd Pkts");
        alias("Total Length of Bwd Packets", "totlen_bwd_pkts", "Total Length of Bwd Packet", "TotLen Bwd Pkts");
        alias("Fwd Packet Length Max", "fwd_pkt_len_max", "Fwd Pkt Len Max");
        alias("Fwd Packet Length Min", "fwd_pkt_len_min", "Fwd Pkt Len Min");
        alias("Fwd Packet Length Mean", "fwd_pkt_len_mean", "Fwd Pkt Len Mean");
        alias("Fwd Packet Length Std", "fwd_pkt_len_std", "Fwd Pkt Len Std");
        alias("Bwd Packet Length Max", "bwd_pkt_len_max", "Bwd Pkt Len Max");
        alias("Bwd Packet Length Min", "bwd_pkt_len_min", "Bwd Pkt Len Min");
        alias("Bwd Packet Length Mean", "bwd_pkt_len_mean", "Bwd Pkt Len Mean");
        alias("Bwd Packet Length Std", "bwd_pkt_len_std", "Bwd Pkt Len Std");
        alias("Flow Bytes/s", "flow_byts_s", "Flow Byts/s");
        alias("Flow Packets/s", "flow_pkts_s", "Flow Pkts/s");
        alias("Fwd IAT Total", "fwd_iat_tot", "Fwd IAT Tot");
        alias("Bwd IAT Total", "bwd_iat_tot", "Bwd IAT Tot");
        alias("Fwd Header Length", "fwd_header_len", "Fwd Header Len");
        alias("Bwd Header Length", "bwd_header_len", "Bwd Header Len");
        alias("Fwd Packets/s", "fwd_pkts_s", "Fwd Pkts/s");
        alias("Bwd Packets/s", "bwd_pkts_s", "Bwd Pkts/s");
        alias("Min Packet Length", "pkt_len_min", "Packet Length Min", "Pkt Len Min");
        alias("Max Packet Length", "pkt_len_max", "Packet Length Max", "Pkt Len Max");
        alias("Packet Length Mean", "pkt_len_mean", "Pkt Len Mean");
        alias("Packet Length Std", "pkt_len_std", "Pkt Len Std");
        alias("Packet Length Variance", "pkt_len_var", "Pkt Len Var");
        alias("FIN Flag Count", "fin_flag_cnt", "FIN Flag Cnt");
        alias("SYN Flag Count", "syn_flag_cnt", "SYN Flag Cnt");
        alias("RST Flag Count", "rst_flag_cnt", "RST Flag Cnt");
        alias("PSH Flag Count", "psh_flag_cnt", "PSH Flag Cnt");
        alias("ACK Flag Count", "ack_flag_cnt", "ACK Flag Cnt");
        alias("URG Flag Count", "urg_flag_cnt", "URG Flag Cnt");
        // CICIDS2017 의 "CWE Flag Count" 는 실제로는 CWR 플래그 (CICFlowMeter 표기 오류)
        alias("CWE Flag Count", "cwe_flag_count", "cwr_flag_count", "CWR Flag Count", "CWE Flag Cnt");
        alias("ECE Flag Count", "ece_flag_cnt", "ECE Flag Cnt");
        alias("Down/Up Ratio", "down_up_ratio");
        alias("Average Packet Size", "pkt_size_avg", "Pkt Size Avg");
        alias("Avg Fwd Segment Size", "fwd_seg_size_avg", "Fwd Segment Size Avg", "Fwd Seg Size Avg");
        alias("Avg Bwd Segment Size", "bwd_seg_size_avg", "Bwd Segment Size Avg", "Bwd Seg Size Avg");
        alias("Fwd Avg Bytes/Bulk", "fwd_byts_b_avg", "Fwd Bytes/Bulk Avg", "Fwd Byts/b Avg");
        alias("Fwd Avg Packets/Bulk", "fwd_pkts_b_avg", "Fwd Packet/Bulk Avg", "Fwd Pkts/b Avg");
        alias("Fwd Avg Bulk Rate", "fwd_blk_rate_avg", "Fwd Bulk Rate Avg", "Fwd Blk Rate Avg");
        alias("Bwd Avg Bytes/Bulk", "bwd_byts_b_avg", "Bwd Bytes/Bulk Avg", "Bwd Byts/b Avg");
        alias("Bwd Avg Packets/Bulk", "bwd_pkts_b_avg", "Bwd Packet/Bulk Avg", "Bwd Pkts/b Avg");
        alias("Bwd Avg Bulk Rate", "bwd_blk_rate_avg", "Bwd Bulk Rate Avg", "Bwd Blk Rate Avg");
        alias("Subflow Fwd Packets", "subflow_fwd_pkts", "Subflow Fwd Pkts");
        alias("Subflow Fwd Bytes", "subflow_fwd_byts", "Subflow Fwd Byts");
        alias("Subflow Bwd Packets", "subflow_bwd_pkts", "Subflow Bwd Pkts");
        alias("Subflow Bwd Bytes", "subflow_bwd_byts", "Subflow Bwd Byts");
        alias("Init_Win_bytes_forward", "init_fwd_win_byts", "FWD Init Win Bytes", "Init Fwd Win Byts");
        alias("Init_Win_bytes_backward", "init_bwd_win_byts", "Bwd Init Win Bytes", "Init Bwd Win Byts");
        alias("act_data_pkt_fwd", "fwd_act_data_pkts", "Fwd Act Data Pkts");
        alias("min_seg_size_forward", "fwd_seg_size_min", "Fwd Seg Size Min");
    }

    private static void alias(String canonical, String... aliases) {
        for (String a : aliases) {
            ALIASES.put(normalize(a), canonical);
        }
    }

    /** 소문자 + 영숫자만 남긴 정규화 키 */
    public static String normalize(String name) {
        if (name == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(name.length());
        for (char c : name.toLowerCase(Locale.ROOT).toCharArray()) {
            if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    /**
     * 원본 컬럼명을 표준 이름으로 변환. 알 수 없는 컬럼은 null.
     */
    public static String canonicalName(String rawName) {
        if (rawName == null) {
            return null;
        }
        String trimmed = rawName.strip().replace("\uFEFF", "");
        return ALIASES.get(normalize(trimmed));
    }

    /**
     * CSV 헤더 전체를 표준 이름 배열로 변환. 같은 이름이 두 번 나오면
     * (CICIDS2017 의 "Fwd Header Length" 중복) 두 번째는 "Fwd Header Length.1" 로 처리하고,
     * 그 외 중복이나 알 수 없는 컬럼은 null 로 둔다.
     */
    public static String[] mapHeader(String[] rawHeader) {
        String[] mapped = new String[rawHeader.length];
        Set<String> used = new LinkedHashSet<>();
        for (int i = 0; i < rawHeader.length; i++) {
            String name = canonicalName(rawHeader[i]);
            if (name != null && used.contains(name)) {
                name = "Fwd Header Length".equals(name) && !used.contains(DUPLICATE_FWD_HEADER)
                        ? DUPLICATE_FWD_HEADER : null;
            }
            if (name != null) {
                used.add(name);
            }
            mapped[i] = name;
        }
        return mapped;
    }

    /**
     * 학습 후보 Feature 목록.
     *
     * @param featureSet         ALL(77개 전체) 또는 SELECTED(Packet Analysis 제외 후보 제거)
     * @param useDestinationPort Destination Port 를 특징으로 쓸지 여부 (기본 false: 환경 과적합 위험)
     */
    public static List<String> candidateFeatures(FeatureSet featureSet, boolean useDestinationPort) {
        List<String> result = new ArrayList<>();
        for (String f : CICIDS2017_FEATURES) {
            if (DUPLICATE_FWD_HEADER.equals(f)) {
                continue;
            }
            if (DESTINATION_PORT.equals(f) && !useDestinationPort) {
                continue;
            }
            if (featureSet == FeatureSet.SELECTED && PACKET_ANALYSIS_EXCLUDE_CANDIDATES.contains(f)) {
                continue;
            }
            result.add(f);
        }
        return result;
    }
}
