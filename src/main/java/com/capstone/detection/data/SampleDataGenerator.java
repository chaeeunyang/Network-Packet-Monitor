package com.capstone.detection.data;

import com.capstone.detection.feature.FeatureSchema;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

/**
 * 실제 CICIDS2017 파일이 없어도 학습·평가·대시보드 연동을 즉시 검증할 수 있도록
 * CICIDS2017 형식의 학습용 CSV 와 CICFlowMeter 형식의 캡처 CSV 를 생성한다.
 *
 * <ul>
 *   <li>컬럼명 앞 공백, 중복 컬럼(" Fwd Header Length"), NaN/Infinity 행, 중복 행, Web Attack 특수문자 포함</li>
 *   <li>공격 유형별 트래픽 통계 패턴(DDoS, DoS Hulk, PortScan, FTP-Patator, Web Attack, Bot)을 모사</li>
 *   <li>캡처 샘플은 Python/Java CICFlowMeter 별칭 컬럼명(src_ip, dst_ip, tot_fwd_pkts 등)으로 생성해 호환성 매핑 검증</li>
 * </ul>
 */
public final class SampleDataGenerator {

    private SampleDataGenerator() {
    }

    public record GeneratedPaths(Path trainingCsv, Path cicflowmeterCaptureCsv) {
    }

    public static GeneratedPaths generate(Path outDir, int trainingRows, int captureRows, long seed) throws IOException {
        Files.createDirectories(outDir);
        Path trainCsv = outDir.resolve("sample_cicids2017_train.csv");
        Path captureCsv = outDir.resolve("sample_cicflowmeter_capture.csv");
        writeCicidsTrainingCsv(trainCsv, trainingRows, seed);
        writeCicflowmeterCaptureCsv(captureCsv, captureRows, seed + 999);
        return new GeneratedPaths(trainCsv, captureCsv);
    }

    public static void writeCicidsTrainingCsv(Path path, int rows, long seed) throws IOException {
        Random rnd = new Random(seed);
        List<String> cols = FeatureSchema.CICIDS2017_FEATURES;

        try (BufferedWriter w = Files.newBufferedWriter(path, StandardCharsets.UTF_8)) {
            // 원본 CICIDS2017 처럼 컬럼명 앞에 공백 포함 + 중복 Fwd Header Length 재현
            for (int j = 0; j < cols.size(); j++) {
                String c = cols.get(j);
                if (FeatureSchema.DUPLICATE_FWD_HEADER.equals(c)) {
                    c = "Fwd Header Length";
                }
                w.write(" " + c);
                w.write(',');
            }
            w.write(" Label\n");

            String lastLine = null;
            for (int i = 0; i < rows; i++) {
                String rawLabel = pickLabel(rnd);
                Map<String, Double> vals = synthesizeProfile(rawLabel, rnd);

                // 일부 행에 의도적으로 Infinity / NaN 삽입 -> 전처리 필터 동작 검증
                if (i == 5) vals.put("Flow Bytes/s", Double.POSITIVE_INFINITY);
                if (i == 11) vals.put("Flow Packets/s", Double.NaN);

                StringBuilder line = new StringBuilder();
                for (String c : cols) {
                    String key = FeatureSchema.DUPLICATE_FWD_HEADER.equals(c) ? "Fwd Header Length" : c;
                    double v = vals.getOrDefault(key, 0.0);
                    if (Double.isInfinite(v)) line.append("Infinity");
                    else if (Double.isNaN(v)) line.append("NaN");
                    else line.append(String.format("%.4f", v));
                    line.append(',');
                }
                line.append(rawLabel);
                String built = line.toString();
                w.write(built);
                w.write('\n');

                // 약 2% 확률로 중복 행 삽입 -> 중복 제거 로직 검증
                if (lastLine != null && i % 50 == 25) {
                    w.write(lastLine);
                    w.write('\n');
                }
                if (i > 15) {
                    lastLine = built;
                }
            }
        }
    }

    /**
     * 실시간 캡처 후 CICFlowMeter 가 출력하는 형식(식별 컬럼 + snake_case 별칭 컬럼명)의 샘플 CSV 생성.
     */
    public static void writeCicflowmeterCaptureCsv(Path path, int rows, long seed) throws IOException {
        Random rnd = new Random(seed);
        DateTimeFormatter tsFmt = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
        LocalDateTime baseTime = LocalDateTime.now().minusMinutes(15);

        // CICFlowMeter 에서 자주 나오는 snake_case / 축약 헤더 구성
        Map<String, String> headerMap = new LinkedHashMap<>();
        headerMap.put("Flow ID", "Flow ID");
        headerMap.put("Timestamp", "Timestamp");
        headerMap.put("src_ip", "Source IP");
        headerMap.put("src_port", "Source Port");
        headerMap.put("dst_ip", "Destination IP");
        headerMap.put("dst_port", "Destination Port");
        headerMap.put("Protocol", "Protocol");
        headerMap.put("Flow Duration", "Flow Duration");
        headerMap.put("tot_fwd_pkts", "Total Fwd Packets");
        headerMap.put("tot_bwd_pkts", "Total Backward Packets");
        headerMap.put("totlen_fwd_pkts", "Total Length of Fwd Packets");
        headerMap.put("totlen_bwd_pkts", "Total Length of Bwd Packets");
        headerMap.put("fwd_pkt_len_max", "Fwd Packet Length Max");
        headerMap.put("fwd_pkt_len_min", "Fwd Packet Length Min");
        headerMap.put("fwd_pkt_len_mean", "Fwd Packet Length Mean");
        headerMap.put("fwd_pkt_len_std", "Fwd Packet Length Std");
        headerMap.put("bwd_pkt_len_max", "Bwd Packet Length Max");
        headerMap.put("bwd_pkt_len_min", "Bwd Packet Length Min");
        headerMap.put("bwd_pkt_len_mean", "Bwd Packet Length Mean");
        headerMap.put("bwd_pkt_len_std", "Bwd Packet Length Std");
        headerMap.put("flow_byts_s", "Flow Bytes/s");
        headerMap.put("flow_pkts_s", "Flow Packets/s");
        headerMap.put("Flow IAT Mean", "Flow IAT Mean");
        headerMap.put("Flow IAT Std", "Flow IAT Std");
        headerMap.put("Flow IAT Max", "Flow IAT Max");
        headerMap.put("Flow IAT Min", "Flow IAT Min");
        headerMap.put("fwd_iat_tot", "Fwd IAT Total");
        headerMap.put("Fwd IAT Mean", "Fwd IAT Mean");
        headerMap.put("Fwd IAT Std", "Fwd IAT Std");
        headerMap.put("Fwd IAT Max", "Fwd IAT Max");
        headerMap.put("Fwd IAT Min", "Fwd IAT Min");
        headerMap.put("bwd_iat_tot", "Bwd IAT Total");
        headerMap.put("Bwd IAT Mean", "Bwd IAT Mean");
        headerMap.put("Bwd IAT Std", "Bwd IAT Std");
        headerMap.put("Bwd IAT Max", "Bwd IAT Max");
        headerMap.put("Bwd IAT Min", "Bwd IAT Min");
        headerMap.put("Fwd PSH Flags", "Fwd PSH Flags");
        headerMap.put("fwd_header_len", "Fwd Header Length");
        headerMap.put("bwd_header_len", "Bwd Header Length");
        headerMap.put("fwd_pkts_s", "Fwd Packets/s");
        headerMap.put("bwd_pkts_s", "Bwd Packets/s");
        headerMap.put("pkt_len_min", "Min Packet Length");
        headerMap.put("pkt_len_max", "Max Packet Length");
        headerMap.put("pkt_len_mean", "Packet Length Mean");
        headerMap.put("pkt_len_std", "Packet Length Std");
        headerMap.put("pkt_len_var", "Packet Length Variance");
        headerMap.put("fin_flag_cnt", "FIN Flag Count");
        headerMap.put("syn_flag_cnt", "SYN Flag Count");
        headerMap.put("rst_flag_cnt", "RST Flag Count");
        headerMap.put("psh_flag_cnt", "PSH Flag Count");
        headerMap.put("ack_flag_cnt", "ACK Flag Count");
        headerMap.put("urg_flag_cnt", "URG Flag Count");
        headerMap.put("down_up_ratio", "Down/Up Ratio");
        headerMap.put("pkt_size_avg", "Average Packet Size");
        headerMap.put("fwd_seg_size_avg", "Avg Fwd Segment Size");
        headerMap.put("bwd_seg_size_avg", "Avg Bwd Segment Size");
        headerMap.put("subflow_fwd_byts", "Subflow Fwd Bytes");
        headerMap.put("subflow_bwd_byts", "Subflow Bwd Bytes");
        headerMap.put("init_fwd_win_byts", "Init_Win_bytes_forward");
        headerMap.put("init_bwd_win_byts", "Init_Win_bytes_backward");
        headerMap.put("fwd_act_data_pkts", "act_data_pkt_fwd");
        headerMap.put("fwd_seg_size_min", "min_seg_size_forward");
        headerMap.put("Active Mean", "Active Mean");
        headerMap.put("Active Std", "Active Std");
        headerMap.put("Active Max", "Active Max");
        headerMap.put("Active Min", "Active Min");
        headerMap.put("Idle Mean", "Idle Mean");
        headerMap.put("Idle Std", "Idle Std");
        headerMap.put("Idle Max", "Idle Max");
        headerMap.put("Idle Min", "Idle Min");

        List<String> rawHeaders = new ArrayList<>(headerMap.keySet());
        String[] attackerIps = {"203.0.113.45", "198.51.100.23", "192.0.2.99", "203.0.113.88"};
        String[] normalIps = {"192.168.10.12", "192.168.10.15", "192.168.10.25", "192.168.10.31", "192.168.10.50"};
        String[] serverIps = {"192.168.10.100", "192.168.10.101", "10.0.0.10"};

        try (BufferedWriter w = Files.newBufferedWriter(path, StandardCharsets.UTF_8)) {
            w.write(String.join(",", rawHeaders));
            w.write('\n');

            for (int i = 0; i < rows; i++) {
                String label = pickCaptureLabel(rnd);
                boolean benign = "BENIGN".equals(label);
                Map<String, Double> vals = synthesizeProfile(label, rnd);

                String srcIp = benign
                        ? normalIps[rnd.nextInt(normalIps.length)]
                        : attackerIps[rnd.nextInt(attackerIps.length)];
                String dstIp = serverIps[rnd.nextInt(serverIps.length)];
                int srcPort = 30000 + rnd.nextInt(30000);
                int dstPort = vals.get("Destination Port").intValue();
                int proto = dstPort == 53 ? 17 : 6;
                String ts = baseTime.plusSeconds(i * 3L + rnd.nextInt(3)).format(tsFmt);
                String flowId = srcIp + "-" + dstIp + "-" + srcPort + "-" + dstPort + "-" + proto;

                for (int c = 0; c < rawHeaders.size(); c++) {
                    if (c > 0) w.write(',');
                    String canon = headerMap.get(rawHeaders.get(c));
                    switch (canon) {
                        case "Flow ID" -> w.write(flowId);
                        case "Timestamp" -> w.write(ts);
                        case "Source IP" -> w.write(srcIp);
                        case "Source Port" -> w.write(String.valueOf(srcPort));
                        case "Destination IP" -> w.write(dstIp);
                        case "Destination Port" -> w.write(String.valueOf(dstPort));
                        case "Protocol" -> w.write(String.valueOf(proto));
                        default -> w.write(String.format("%.4f", vals.getOrDefault(canon, 0.0)));
                    }
                }
                w.write('\n');
            }
        }
    }

    private static String pickLabel(Random rnd) {
        double p = rnd.nextDouble();
        if (p < 0.55) return "BENIGN";
        if (p < 0.70) return "DoS Hulk";
        if (p < 0.75) return "DoS GoldenEye";
        if (p < 0.85) return "DDoS";
        if (p < 0.92) return "PortScan";
        if (p < 0.96) return "FTP-Patator";
        if (p < 0.985) return "Web Attack \uFFFD Brute Force";
        return "Bot";
    }

    private static String pickCaptureLabel(Random rnd) {
        double p = rnd.nextDouble();
        if (p < 0.72) return "BENIGN";
        if (p < 0.82) return "DDoS";
        if (p < 0.90) return "PortScan";
        if (p < 0.95) return "DoS Hulk";
        if (p < 0.98) return "FTP-Patator";
        return "Web Attack \uFFFD Brute Force";
    }

    private static Map<String, Double> synthesizeProfile(String rawLabel, Random rnd) {
        Map<String, Double> m = new LinkedHashMap<>();
        for (String f : FeatureSchema.CICIDS2017_FEATURES) {
            if (!FeatureSchema.DUPLICATE_FWD_HEADER.equals(f)) {
                m.put(f, 0.0);
            }
        }

        double dur, fwdPkts, bwdPkts, fwdLenMean, bwdLenMean, minPktLen, iatStd, idleMean;
        int dstPort;
        int syn = 0, fin = 0, psh = 0, ack = 1, rst = 0, urg = 0;
        double initWinFwd, initWinBwd;

        if ("BENIGN".equals(rawLabel)) {
            int[] ports = {80, 443, 53, 8080, 22};
            dstPort = ports[rnd.nextInt(ports.length)];
            dur = jitter(rnd, 120_000, 0.6);
            fwdPkts = Math.max(2, Math.round(jitter(rnd, 10, 0.5)));
            bwdPkts = Math.max(2, Math.round(jitter(rnd, 12, 0.5)));
            fwdLenMean = jitter(rnd, 95, 0.35);
            bwdLenMean = jitter(rnd, 420, 0.40);
            minPktLen = dstPort == 53 ? jitter(rnd, 42, 0.15) : jitter(rnd, 32, 0.3);
            iatStd = jitter(rnd, 8_500, 0.4);
            idleMean = 0;
            psh = 1; fin = rnd.nextDouble() < 0.5 ? 1 : 0;
            initWinFwd = 29200; initWinBwd = 28960;
        } else if (rawLabel.startsWith("DoS")) {
            dstPort = 80;
            dur = jitter(rnd, 82_000_000, 0.25);
            fwdPkts = Math.max(5, Math.round(jitter(rnd, 8, 0.3)));
            bwdPkts = Math.max(4, Math.round(jitter(rnd, 6, 0.3)));
            fwdLenMean = jitter(rnd, 62, 0.25);
            bwdLenMean = jitter(rnd, 1930, 0.20);
            minPktLen = 0;
            iatStd = jitter(rnd, 24_000_000, 0.25);
            idleMean = jitter(rnd, 65_000_000, 0.20);
            fin = 1; ack = 1;
            initWinFwd = 256; initWinBwd = 235;
        } else if ("DDoS".equals(rawLabel)) {
            dstPort = 80;
            dur = jitter(rnd, 18_000_000, 0.35);
            fwdPkts = Math.max(3, Math.round(jitter(rnd, 5, 0.3)));
            bwdPkts = Math.max(0, Math.round(jitter(rnd, 4, 0.5)));
            fwdLenMean = jitter(rnd, 8.6, 0.20);
            bwdLenMean = jitter(rnd, 2900, 0.25);
            minPktLen = jitter(rnd, 6, 0.1);
            iatStd = jitter(rnd, 6_500_000, 0.30);
            idleMean = jitter(rnd, 14_000_000, 0.30);
            psh = 0; ack = 1;
            initWinFwd = 256; initWinBwd = 229;
        } else if ("PortScan".equals(rawLabel)) {
            dstPort = 1 + rnd.nextInt(10000);
            dur = jitter(rnd, 65, 0.45);
            fwdPkts = 1;
            bwdPkts = 1;
            fwdLenMean = jitter(rnd, 2.0, 0.2);
            bwdLenMean = jitter(rnd, 6.0, 0.1);
            minPktLen = 2;
            iatStd = jitter(rnd, 12, 0.5);
            idleMean = 0;
            syn = 1; rst = 1; psh = 1;
            initWinFwd = 1024; initWinBwd = 0;
        } else if (rawLabel.contains("Patator")) {
            dstPort = 21;
            dur = jitter(rnd, 4_200_000, 0.30);
            fwdPkts = Math.max(6, Math.round(jitter(rnd, 9, 0.25)));
            bwdPkts = Math.max(6, Math.round(jitter(rnd, 15, 0.25)));
            fwdLenMean = jitter(rnd, 14, 0.25);
            bwdLenMean = jitter(rnd, 18, 0.25);
            minPktLen = 0;
            iatStd = jitter(rnd, 650_000, 0.30);
            idleMean = 0;
            psh = 1; ack = 1; syn = 0;
            initWinFwd = 29200; initWinBwd = 227;
        } else if (rawLabel.startsWith("Web Attack")) {
            dstPort = 80;
            dur = jitter(rnd, 5_600_000, 0.30);
            fwdPkts = Math.max(4, Math.round(jitter(rnd, 18, 0.30)));
            bwdPkts = Math.max(4, Math.round(jitter(rnd, 12, 0.30)));
            fwdLenMean = jitter(rnd, 210, 0.25);
            bwdLenMean = jitter(rnd, 160, 0.30);
            minPktLen = 0;
            iatStd = jitter(rnd, 950_000, 0.30);
            idleMean = 0;
            psh = 1; ack = 1;
            initWinFwd = 29200; initWinBwd = 28960;
        } else { // Bot
            dstPort = 8080;
            dur = jitter(rnd, 720_000, 0.30);
            fwdPkts = Math.max(3, Math.round(jitter(rnd, 4, 0.2)));
            bwdPkts = Math.max(3, Math.round(jitter(rnd, 4, 0.2)));
            fwdLenMean = jitter(rnd, 68, 0.20);
            bwdLenMean = jitter(rnd, 42, 0.20);
            minPktLen = 6;
            iatStd = jitter(rnd, 210_000, 0.25);
            idleMean = 0;
            psh = 1; ack = 1; urg = 0;
            initWinFwd = 8192; initWinBwd = 256;
        }

        double totFwdBytes = fwdPkts * fwdLenMean;
        double totBwdBytes = bwdPkts * bwdLenMean;
        double totPkts = Math.max(1, fwdPkts + bwdPkts);
        double totBytes = totFwdBytes + totBwdBytes;
        double durSec = Math.max(dur / 1_000_000.0, 1e-6);
        double maxPktLen = Math.max(fwdLenMean * 1.6, bwdLenMean * 1.5);
        double pktMean = totBytes / totPkts;
        double pktStd = Math.abs(maxPktLen - minPktLen) * 0.32;

        m.put("Destination Port", (double) dstPort);
        m.put("Flow Duration", dur);
        m.put("Total Fwd Packets", fwdPkts);
        m.put("Total Backward Packets", bwdPkts);
        m.put("Total Length of Fwd Packets", totFwdBytes);
        m.put("Total Length of Bwd Packets", totBwdBytes);
        m.put("Fwd Packet Length Max", fwdLenMean * 1.6);
        m.put("Fwd Packet Length Min", minPktLen);
        m.put("Fwd Packet Length Mean", fwdLenMean);
        m.put("Fwd Packet Length Std", fwdLenMean * 0.35);
        m.put("Bwd Packet Length Max", bwdLenMean * 1.5);
        m.put("Bwd Packet Length Min", bwdPkts > 0 ? minPktLen * 0.5 : 0);
        m.put("Bwd Packet Length Mean", bwdLenMean);
        m.put("Bwd Packet Length Std", bwdLenMean * 0.4);
        m.put("Flow Bytes/s", totBytes / durSec);
        m.put("Flow Packets/s", totPkts / durSec);
        m.put("Flow IAT Mean", dur / Math.max(1, totPkts - 1));
        m.put("Flow IAT Std", iatStd);
        m.put("Flow IAT Max", Math.max(dur * 0.65, iatStd * 1.5));
        m.put("Flow IAT Min", Math.max(1, dur * 0.01));
        m.put("Fwd IAT Total", fwdPkts > 1 ? dur * 0.9 : 0);
        m.put("Fwd IAT Mean", fwdPkts > 1 ? (dur * 0.9) / (fwdPkts - 1) : 0);
        m.put("Fwd IAT Std", fwdPkts > 1 ? iatStd * 0.9 : 0);
        m.put("Fwd IAT Max", fwdPkts > 1 ? dur * 0.6 : 0);
        m.put("Fwd IAT Min", fwdPkts > 1 ? Math.max(1, dur * 0.02) : 0);
        m.put("Bwd IAT Total", bwdPkts > 1 ? dur * 0.85 : 0);
        m.put("Bwd IAT Mean", bwdPkts > 1 ? (dur * 0.85) / (bwdPkts - 1) : 0);
        m.put("Bwd IAT Std", bwdPkts > 1 ? iatStd * 0.8 : 0);
        m.put("Bwd IAT Max", bwdPkts > 1 ? dur * 0.55 : 0);
        m.put("Bwd IAT Min", bwdPkts > 1 ? Math.max(1, dur * 0.02) : 0);
        m.put("Fwd PSH Flags", (double) syn);
        m.put("Fwd Header Length", fwdPkts * 20);
        m.put("Bwd Header Length", bwdPkts * 20);
        m.put("Fwd Packets/s", fwdPkts / durSec);
        m.put("Bwd Packets/s", bwdPkts / durSec);
        m.put("Min Packet Length", minPktLen);
        m.put("Max Packet Length", maxPktLen);
        m.put("Packet Length Mean", pktMean);
        m.put("Packet Length Std", pktStd);
        m.put("Packet Length Variance", pktStd * pktStd);
        m.put("FIN Flag Count", (double) fin);
        m.put("SYN Flag Count", (double) syn);
        m.put("RST Flag Count", (double) rst);
        m.put("PSH Flag Count", (double) psh);
        m.put("ACK Flag Count", (double) ack);
        m.put("URG Flag Count", (double) urg);
        m.put("Down/Up Ratio", fwdPkts > 0 ? Math.floor(bwdPkts / fwdPkts) : 0);
        m.put("Average Packet Size", pktMean * 1.05);
        m.put("Avg Fwd Segment Size", fwdLenMean);
        m.put("Avg Bwd Segment Size", bwdLenMean);
        m.put("Subflow Fwd Packets", fwdPkts);
        m.put("Subflow Fwd Bytes", totFwdBytes);
        m.put("Subflow Bwd Packets", bwdPkts);
        m.put("Subflow Bwd Bytes", totBwdBytes);
        m.put("Init_Win_bytes_forward", initWinFwd);
        m.put("Init_Win_bytes_backward", initWinBwd);
        m.put("act_data_pkt_fwd", Math.max(0, fwdPkts - 1));
        m.put("min_seg_size_forward", 20.0);
        m.put("Active Mean", idleMean > 0 ? jitter(rnd, 150_000, 0.3) : 0);
        m.put("Active Std", 0.0);
        m.put("Active Max", idleMean > 0 ? jitter(rnd, 220_000, 0.3) : 0);
        m.put("Active Min", idleMean > 0 ? jitter(rnd, 90_000, 0.3) : 0);
        m.put("Idle Mean", idleMean);
        m.put("Idle Std", idleMean > 0 ? idleMean * 0.1 : 0);
        m.put("Idle Max", idleMean * 1.15);
        m.put("Idle Min", idleMean * 0.85);
        return m;
    }

    private static double jitter(Random rnd, double mean, double relStd) {
        double v = mean * (1.0 + rnd.nextGaussian() * relStd);
        return Math.max(0.0, v);
    }
}
