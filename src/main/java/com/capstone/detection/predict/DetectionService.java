package com.capstone.detection.predict;

import com.capstone.detection.api.dto.BatchDetectionResponse;
import com.capstone.detection.api.dto.DetectionSummary;
import com.capstone.detection.api.dto.FlowPrediction;
import com.capstone.detection.api.dto.JsonFlowsRequest;
import com.capstone.detection.config.DetectionProperties;
import com.capstone.detection.data.CsvReader;
import com.capstone.detection.feature.FeatureSchema;
import com.capstone.detection.feature.LabelMapper;
import com.capstone.detection.model.ModelBundle;
import com.capstone.detection.model.ModelManager;
import com.capstone.detection.support.Json;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.IntStream;

/**
 * 실시간/배치 네트워크 Flow 침입 탐지 서비스.
 */
@Service
public class DetectionService {

    private static final Logger log = LoggerFactory.getLogger(DetectionService.class);
    private static final Set<String> CRITICAL_TYPES = Set.of("DDoS", "Heartbleed", "Infiltration", "Bot");

    private final ModelManager modelManager;
    private final DetectionHistoryStore historyStore;
    private final DetectionProperties properties;

    public DetectionService(ModelManager modelManager,
                            DetectionHistoryStore historyStore,
                            DetectionProperties properties) {
        this.modelManager = modelManager;
        this.historyStore = historyStore;
        this.properties = properties;
    }

    /**
     * CSV 헤더와 현재 모델 Feature 간의 호환성을 점검한다.
     */
    public CompatibilityReport checkCompatibility(InputStream csvStream) throws IOException {
        try (CsvReader reader = new CsvReader(csvStream)) {
            ModelBundle bundle = modelManager.requireModel().bundle();
            return buildCompatibility(reader.header(), bundle.featureNames());
        }
    }

    public CompatibilityReport checkCompatibility(Path csvPath) throws IOException {
        try (CsvReader reader = CsvReader.open(csvPath)) {
            ModelBundle bundle = modelManager.requireModel().bundle();
            return buildCompatibility(reader.header(), bundle.featureNames());
        }
    }

    /**
     * CSV 스트림을 읽어 전체 Flow 에 대해 침입 탐지를 수행한다.
     */
    public BatchDetectionResponse detectCsv(InputStream csvStream,
                                            String sourceName,
                                            Double customThreshold,
                                            int returnLimit,
                                            boolean recordHistory) throws IOException {
        long t0 = System.nanoTime();
        ModelManager.LoadedModel loaded = modelManager.requireModel();
        ModelBundle bundle = loaded.bundle();
        List<String> modelFeatures = bundle.featureNames();
        int nf = modelFeatures.size();
        double threshold = resolveThreshold(customThreshold);

        List<double[]> featureRows = new ArrayList<>();
        List<RawMeta> metas = new ArrayList<>();
        CompatibilityReport compat;
        AtomicLong imputedCells = new AtomicLong();

        try (CsvReader reader = new CsvReader(csvStream)) {
            String[] rawHeader = reader.header();
            compat = buildCompatibility(rawHeader, modelFeatures);
            String[] mapped = FeatureSchema.mapHeader(rawHeader);

            int[] featureColIdx = new int[nf];
            for (int j = 0; j < nf; j++) {
                featureColIdx[j] = indexOf(mapped, modelFeatures.get(j));
            }

            int flowIdIdx = indexOf(mapped, FeatureSchema.FLOW_ID);
            int tsIdx = indexOf(mapped, FeatureSchema.TIMESTAMP);
            int srcIpIdx = indexOf(mapped, FeatureSchema.SOURCE_IP);
            int srcPortIdx = indexOf(mapped, FeatureSchema.SOURCE_PORT);
            int dstIpIdx = indexOf(mapped, FeatureSchema.DESTINATION_IP);
            int dstPortIdx = indexOf(mapped, FeatureSchema.DESTINATION_PORT);
            int protoIdx = indexOf(mapped, FeatureSchema.PROTOCOL);
            int labelIdx = indexOf(mapped, FeatureSchema.LABEL);
            int durIdx = indexOf(mapped, "Flow Duration");
            int bytsIdx = indexOf(mapped, "Flow Bytes/s");
            int pktsIdx = indexOf(mapped, "Flow Packets/s");

            String[] fields;
            while ((fields = reader.next()) != null) {
                double[] x = new double[nf];
                for (int j = 0; j < nf; j++) {
                    int col = featureColIdx[j];
                    double v = (col >= 0 && col < fields.length) ? CsvReader.parseNumber(fields[col]) : Double.NaN;
                    if (Double.isNaN(v)) {
                        v = bundle.median(j);
                        imputedCells.incrementAndGet();
                    }
                    x[j] = v;
                }
                featureRows.add(x);
                metas.add(new RawMeta(
                        strAt(fields, flowIdIdx),
                        strAt(fields, tsIdx),
                        strAt(fields, srcIpIdx),
                        intAt(fields, srcPortIdx),
                        strAt(fields, dstIpIdx),
                        intAt(fields, dstPortIdx),
                        intAt(fields, protoIdx),
                        labelIdx >= 0 ? LabelMapper.group(strAt(fields, labelIdx)) : null,
                        dblAt(fields, durIdx),
                        dblAt(fields, bytsIdx),
                        dblAt(fields, pktsIdx)));
            }
        }

        return finalizeBatch(featureRows, metas, compat, imputedCells.get(),
                sourceName != null && !sourceName.isBlank() ? sourceName : "uploaded.csv",
                threshold, returnLimit, recordHistory, loaded, t0);
    }

    /**
     * JSON 배열로 전달된 Flow 목록을 탐지한다.
     */
    public BatchDetectionResponse detectJsonFlows(JsonFlowsRequest request,
                                                  int returnLimit,
                                                  boolean recordHistory) throws IOException {
        long t0 = System.nanoTime();
        ModelManager.LoadedModel loaded = modelManager.requireModel();
        ModelBundle bundle = loaded.bundle();
        List<String> modelFeatures = bundle.featureNames();
        int nf = modelFeatures.size();
        double threshold = resolveThreshold(request.threshold());

        Set<String> allKeys = new LinkedHashSet<>();
        for (Map<String, Object> m : request.flows()) {
            if (m != null) allKeys.addAll(m.keySet());
        }
        CompatibilityReport compat = buildCompatibility(allKeys.toArray(String[]::new), modelFeatures);

        List<double[]> featureRows = new ArrayList<>(request.flows().size());
        List<RawMeta> metas = new ArrayList<>(request.flows().size());
        long imputed = 0;

        for (Map<String, Object> rawMap : request.flows()) {
            Map<String, Object> canonicalMap = new LinkedHashMap<>();
            if (rawMap != null) {
                for (Map.Entry<String, Object> e : rawMap.entrySet()) {
                    String canon = FeatureSchema.canonicalName(e.getKey());
                    if (canon != null && !canonicalMap.containsKey(canon)) {
                        canonicalMap.put(canon, e.getValue());
                    }
                }
            }
            double[] x = new double[nf];
            for (int j = 0; j < nf; j++) {
                double v = objToDouble(canonicalMap.get(modelFeatures.get(j)));
                if (Double.isNaN(v)) {
                    v = bundle.median(j);
                    imputed++;
                }
                x[j] = v;
            }
            featureRows.add(x);
            metas.add(new RawMeta(
                    objToStr(canonicalMap.get(FeatureSchema.FLOW_ID)),
                    objToStr(canonicalMap.get(FeatureSchema.TIMESTAMP)),
                    objToStr(canonicalMap.get(FeatureSchema.SOURCE_IP)),
                    objToInt(canonicalMap.get(FeatureSchema.SOURCE_PORT)),
                    objToStr(canonicalMap.get(FeatureSchema.DESTINATION_IP)),
                    objToInt(canonicalMap.get(FeatureSchema.DESTINATION_PORT)),
                    objToInt(canonicalMap.get(FeatureSchema.PROTOCOL)),
                    LabelMapper.group(objToStr(canonicalMap.get(FeatureSchema.LABEL))),
                    objToNullableDouble(canonicalMap.get("Flow Duration")),
                    objToNullableDouble(canonicalMap.get("Flow Bytes/s")),
                    objToNullableDouble(canonicalMap.get("Flow Packets/s"))));
        }

        String srcName = request.sourceName() != null && !request.sourceName().isBlank()
                ? request.sourceName() : "json-flows";
        return finalizeBatch(featureRows, metas, compat, imputed, srcName,
                threshold, returnLimit, recordHistory, loaded, t0);
    }

    public Path getBatchCsvPath(String batchId) {
        String safeId = batchId.replaceAll("[^a-zA-Z0-9._-]", "");
        return Path.of(properties.getResultDir()).resolve(safeId + ".csv");
    }

    // ---------------------------------------------------------------- 내부 처리

    private BatchDetectionResponse finalizeBatch(
            List<double[]> featureRows,
            List<RawMeta> metas,
            CompatibilityReport compat,
            long imputedCells,
            String sourceName,
            double threshold,
            int returnLimit,
            boolean recordHistory,
            ModelManager.LoadedModel loaded,
            long startNano) throws IOException {

        ModelBundle bundle = loaded.bundle();
        List<String> classes = bundle.classNames();
        int benignIdx = bundle.benignIndex();
        Instant now = Instant.now();
        String batchId = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss"))
                + "-" + UUID.randomUUID().toString().substring(0, 6);

        int n = featureRows.size();
        FlowPrediction[] predArray = new FlowPrediction[n];

        IntStream.range(0, n).parallel().forEach(i -> {
            double[] proba = bundle.predictProba(featureRows.get(i));
            double benignProb = (benignIdx >= 0 && benignIdx < proba.length) ? proba[benignIdx] : 0.0;
            double attackProb = clamp01(1.0 - benignProb);
            boolean isAttack = attackProb >= threshold;

            int chosenIdx;
            if (!isAttack && benignIdx >= 0) {
                chosenIdx = benignIdx;
            } else {
                chosenIdx = bestAttackIndex(proba, benignIdx);
            }
            String predictedLabel = classes.get(chosenIdx);
            double confidence = clamp01(proba[chosenIdx]);
            String verdict = isAttack ? "ATTACK" : "BENIGN";
            String severity = computeSeverity(isAttack, predictedLabel, attackProb);

            Map<String, Double> probMap = new LinkedHashMap<>();
            for (int c = 0; c < classes.size(); c++) {
                probMap.put(classes.get(c), round4(proba[c]));
            }

            RawMeta m = metas.get(i);
            predArray[i] = new FlowPrediction(
                    i, batchId, now,
                    m.flowId, m.timestamp, m.srcIp, m.srcPort, m.dstIp, m.dstPort, m.protocol,
                    isAttack, verdict, predictedLabel, m.actualLabel, severity,
                    round4(confidence), round4(attackProb), probMap,
                    m.flowDuration, m.flowBytesPerSec, m.flowPacketsPerSec);
        });

        List<FlowPrediction> allPredictions = Arrays.asList(predArray);
        DetectionSummary summary = DetectionHistoryStore.summarizePredictions(allPredictions);
        double elapsedMs = round2((System.nanoTime() - startNano) / 1e6);

        String savedJson = null;
        String savedCsv = null;
        if (properties.isSaveResultFiles() && recordHistory) {
            Path dir = Path.of(properties.getResultDir());
            Files.createDirectories(dir);
            Path csvPath = dir.resolve(batchId + ".csv");
            Path jsonPath = dir.resolve(batchId + ".json");
            writePredictionsCsv(csvPath, allPredictions);
            savedCsv = csvPath.toString();
            savedJson = jsonPath.toString();
        }

        int safeLimit = returnLimit <= 0 ? allPredictions.size() : Math.min(returnLimit, allPredictions.size());
        List<FlowPrediction> returned = allPredictions.subList(0, safeLimit);

        BatchDetectionResponse response = new BatchDetectionResponse(
                batchId,
                sourceName,
                now,
                bundle.version(),
                loaded.metadata() != null && loaded.metadata().isDemo(),
                threshold,
                imputedCells,
                elapsedMs,
                compat,
                summary,
                savedJson,
                savedCsv,
                returned.size(),
                returned);

        if (savedJson != null) {
            Json.write(Path.of(savedJson), response);
        }
        if (recordHistory) {
            historyStore.record(response, allPredictions);
        }

        log.info("탐지 완료: batchId={}, source={}, 전체={}건, 공격={}건({}%), 소요={}ms",
                batchId, sourceName, summary.totalFlows(), summary.attackCount(),
                String.format("%.1f", summary.attackRatio() * 100), elapsedMs);
        return response;
    }

    static CompatibilityReport buildCompatibility(String[] rawHeader, List<String> requiredFeatures) {
        Map<String, String> mapping = new LinkedHashMap<>();
        List<String> unmapped = new ArrayList<>();
        Set<String> presentCanonical = new LinkedHashSet<>();

        String[] mapped = FeatureSchema.mapHeader(rawHeader);
        for (int i = 0; i < rawHeader.length; i++) {
            String raw = rawHeader[i] == null ? "" : rawHeader[i].strip();
            String canon = mapped[i];
            if (canon != null) {
                mapping.put(raw, canon);
                presentCanonical.add(canon);
            } else if (!raw.isEmpty()) {
                unmapped.add(raw);
            }
        }

        List<String> missing = new ArrayList<>();
        int matched = 0;
        for (String req : requiredFeatures) {
            if (presentCanonical.contains(req)) {
                matched++;
            } else {
                missing.add(req);
            }
        }

        List<String> detectedIds = new ArrayList<>();
        for (String id : FeatureSchema.ID_COLUMNS) {
            if (presentCanonical.contains(id)) {
                detectedIds.add(id);
            }
        }

        double ratio = requiredFeatures.isEmpty() ? 1.0 : (double) matched / requiredFeatures.size();
        return new CompatibilityReport(
                rawHeader.length,
                requiredFeatures.size(),
                matched,
                round4(ratio),
                ratio >= 0.70,
                mapping,
                missing,
                unmapped,
                detectedIds);
    }

    private static void writePredictionsCsv(Path path, List<FlowPrediction> list) throws IOException {
        try (BufferedWriter w = Files.newBufferedWriter(path, StandardCharsets.UTF_8)) {
            w.write("index,batch_id,detected_at,flow_id,timestamp,src_ip,src_port,dst_ip,dst_port,protocol,"
                    + "is_attack,verdict,predicted_label,actual_label,severity,confidence,attack_probability,"
                    + "flow_duration,flow_bytes_per_sec,flow_packets_per_sec\n");
            for (FlowPrediction p : list) {
                w.write(String.valueOf(p.index())); w.write(',');
                w.write(csvCell(p.batchId())); w.write(',');
                w.write(csvCell(p.detectedAt() != null ? p.detectedAt().toString() : "")); w.write(',');
                w.write(csvCell(p.flowId())); w.write(',');
                w.write(csvCell(p.timestamp())); w.write(',');
                w.write(csvCell(p.srcIp())); w.write(',');
                w.write(p.srcPort() != null ? String.valueOf(p.srcPort()) : ""); w.write(',');
                w.write(csvCell(p.dstIp())); w.write(',');
                w.write(p.dstPort() != null ? String.valueOf(p.dstPort()) : ""); w.write(',');
                w.write(p.protocol() != null ? String.valueOf(p.protocol()) : ""); w.write(',');
                w.write(String.valueOf(p.isAttack())); w.write(',');
                w.write(csvCell(p.verdict())); w.write(',');
                w.write(csvCell(p.predictedLabel())); w.write(',');
                w.write(csvCell(p.actualLabel())); w.write(',');
                w.write(csvCell(p.severity())); w.write(',');
                w.write(String.format("%.4f", p.confidence())); w.write(',');
                w.write(String.format("%.4f", p.attackProbability())); w.write(',');
                w.write(p.flowDuration() != null ? String.valueOf(p.flowDuration()) : ""); w.write(',');
                w.write(p.flowBytesPerSec() != null ? String.valueOf(p.flowBytesPerSec()) : ""); w.write(',');
                w.write(p.flowPacketsPerSec() != null ? String.valueOf(p.flowPacketsPerSec()) : "");
                w.write('\n');
            }
        }
    }

    private static String csvCell(String s) {
        if (s == null || s.isEmpty()) return "";
        if (s.indexOf(',') >= 0 || s.indexOf('"') >= 0 || s.indexOf('\n') >= 0) {
            return '"' + s.replace("\"", "\"\"") + '"';
        }
        return s;
    }

    private double resolveThreshold(Double custom) {
        if (custom == null || Double.isNaN(custom)) {
            return properties.getAttackThreshold();
        }
        return Math.clamp(custom, 0.01, 0.99);
    }

    private static int bestAttackIndex(double[] proba, int benignIdx) {
        int best = -1;
        for (int i = 0; i < proba.length; i++) {
            if (i == benignIdx) continue;
            if (best < 0 || proba[i] > proba[best]) {
                best = i;
            }
        }
        return best >= 0 ? best : 0;
    }

    private static String computeSeverity(boolean isAttack, String label, double attackProb) {
        if (!isAttack) return "NONE";
        if (attackProb >= 0.90 || (CRITICAL_TYPES.contains(label) && attackProb >= 0.75)) {
            return "CRITICAL";
        }
        if (attackProb >= 0.75) return "HIGH";
        if (attackProb >= 0.60) return "MEDIUM";
        return "LOW";
    }

    private static int indexOf(String[] arr, String target) {
        for (int i = 0; i < arr.length; i++) {
            if (target.equals(arr[i])) return i;
        }
        return -1;
    }

    private static String strAt(String[] fields, int idx) {
        if (idx < 0 || idx >= fields.length) return null;
        String s = fields[idx].strip();
        return s.isEmpty() ? null : s;
    }

    private static Integer intAt(String[] fields, int idx) {
        String s = strAt(fields, idx);
        if (s == null) return null;
        try {
            return (int) Double.parseDouble(s);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static Double dblAt(String[] fields, int idx) {
        if (idx < 0 || idx >= fields.length) return null;
        double v = CsvReader.parseNumber(fields[idx]);
        return Double.isNaN(v) ? null : round2(v);
    }

    private static double objToDouble(Object o) {
        if (o == null) return Double.NaN;
        if (o instanceof Number num) {
            double v = num.doubleValue();
            return Double.isFinite(v) ? v : Double.NaN;
        }
        return CsvReader.parseNumber(o.toString());
    }

    private static Double objToNullableDouble(Object o) {
        double v = objToDouble(o);
        return Double.isNaN(v) ? null : round2(v);
    }

    private static String objToStr(Object o) {
        if (o == null) return null;
        String s = o.toString().strip();
        return s.isEmpty() ? null : s;
    }

    private static Integer objToInt(Object o) {
        if (o == null) return null;
        if (o instanceof Number num) return num.intValue();
        try {
            return (int) Double.parseDouble(o.toString().strip());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static double clamp01(double v) {
        if (Double.isNaN(v)) return 0.0;
        return Math.clamp(v, 0.0, 1.0);
    }

    private static double round4(double v) {
        return Math.round(v * 10000.0) / 10000.0;
    }

    private static double round2(double v) {
        return Math.round(v * 100.0) / 100.0;
    }

    private record RawMeta(
            String flowId,
            String timestamp,
            String srcIp,
            Integer srcPort,
            String dstIp,
            Integer dstPort,
            Integer protocol,
            String actualLabel,
            Double flowDuration,
            Double flowBytesPerSec,
            Double flowPacketsPerSec) {
    }
}
