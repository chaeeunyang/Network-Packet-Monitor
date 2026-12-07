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
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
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
    private static final Set<Integer> LOCAL_DISCOVERY_UDP_PORTS = Set.of(
            67, 68, 123, 137, 138, 1900, 3702, 5353, 5355
    );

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
            int fwdPktsIdx = indexOf(mapped, "Total Fwd Packets");
            int bwdPktsIdx = indexOf(mapped, "Total Backward Packets");
            int fwdLenIdx = indexOf(mapped, "Total Length of Fwd Packets");
            int bwdLenIdx = indexOf(mapped, "Total Length of Bwd Packets");
            int finIdx = indexOf(mapped, "FIN Flag Count");
            int synIdx = indexOf(mapped, "SYN Flag Count");
            int rstIdx = indexOf(mapped, "RST Flag Count");
            int pshIdx = indexOf(mapped, "PSH Flag Count");
            int ackIdx = indexOf(mapped, "ACK Flag Count");
            int urgIdx = indexOf(mapped, "URG Flag Count");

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

                double fwdPkts = zeroIfNan(rawDblAt(fields, fwdPktsIdx));
                double bwdPkts = zeroIfNan(rawDblAt(fields, bwdPktsIdx));
                double totBytes = zeroIfNan(rawDblAt(fields, fwdLenIdx)) + zeroIfNan(rawDblAt(fields, bwdLenIdx));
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
                        dblAt(fields, pktsIdx),
                        fwdPkts,
                        bwdPkts,
                        totBytes,
                        zeroIfNan(rawDblAt(fields, finIdx)),
                        zeroIfNan(rawDblAt(fields, synIdx)),
                        zeroIfNan(rawDblAt(fields, rstIdx)),
                        zeroIfNan(rawDblAt(fields, pshIdx)),
                        zeroIfNan(rawDblAt(fields, ackIdx)),
                        rawDblAt(fields, ackIdx),
                        zeroIfNan(rawDblAt(fields, urgIdx))));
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

            double fwdPkts = zeroIfNan(objToDouble(canonicalMap.get("Total Fwd Packets")));
            double bwdPkts = zeroIfNan(objToDouble(canonicalMap.get("Total Backward Packets")));
            double totBytes = zeroIfNan(objToDouble(canonicalMap.get("Total Length of Fwd Packets")))
                    + zeroIfNan(objToDouble(canonicalMap.get("Total Length of Bwd Packets")));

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
                    objToNullableDouble(canonicalMap.get("Flow Packets/s")),
                    fwdPkts,
                    bwdPkts,
                    totBytes,
                    zeroIfNan(objToDouble(canonicalMap.get("FIN Flag Count"))),
                    zeroIfNan(objToDouble(canonicalMap.get("SYN Flag Count"))),
                    zeroIfNan(objToDouble(canonicalMap.get("RST Flag Count"))),
                    zeroIfNan(objToDouble(canonicalMap.get("PSH Flag Count"))),
                    zeroIfNan(objToDouble(canonicalMap.get("ACK Flag Count"))),
                    objToDouble(canonicalMap.get("ACK Flag Count")),
                    zeroIfNan(objToDouble(canonicalMap.get("URG Flag Count")))));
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

        String lowerSrc = sourceName == null ? "" : sourceName.toLowerCase(Locale.ROOT);
        boolean isLiveCapture = lowerSrc.startsWith("live-");
        boolean isSimCapture = "live-sim0".equals(lowerSrc);
        boolean isPcapFile = lowerSrc.endsWith(".pcap") || lowerSrc.endsWith(".pcapng") || lowerSrc.endsWith(".cap");
        boolean applyDomainGuardrails = isLiveCapture || isPcapFile;

        // 배치/윈도우 내 호스트별 목적지 포트 다양성, 동일 IP 쌍 Flow 빈도, 무응답 SYN Flow 수 계산
        Map<String, Set<Integer>> distinctPortsBySrc = new HashMap<>();
        Map<String, Integer> pairFlowCounts = new HashMap<>();
        Map<String, Integer> unansweredSynFlowsByPair = new HashMap<>();
        if (applyDomainGuardrails) {
            for (RawMeta m : metas) {
                if (m.srcIp != null && m.dstPort != null && m.dstPort > 0) {
                    distinctPortsBySrc.computeIfAbsent(m.srcIp, k -> new HashSet<>()).add(m.dstPort);
                }
                if (m.srcIp != null && m.dstIp != null) {
                    String pairKey = m.srcIp + "->" + m.dstIp;
                    pairFlowCounts.merge(pairKey, 1, Integer::sum);
                    if (m.protocol != null && m.protocol == 6
                            && m.bwdPkts == 0.0 && m.ackFlag == 0.0 && m.synFlag >= 1.0) {
                        unansweredSynFlowsByPair.merge(pairKey, 1, Integer::sum);
                    }
                }
            }
        }

        IntStream.range(0, n).parallel().forEach(i -> {
            double[] proba = bundle.predictProba(featureRows.get(i));
            RawMeta m = metas.get(i);

            double benignProb = (benignIdx >= 0 && benignIdx < proba.length) ? proba[benignIdx] : 0.0;
            int bestAtkIdx = bestAttackIndex(proba, benignIdx);
            double bestAtkProb = bestAtkIdx >= 0 ? proba[bestAtkIdx] : 0.0;
            double rawAttackProb = clamp01(1.0 - benignProb);

            // 다중 클래스 분산 불확실성 보정:
            // 8개 공격 클래스에 작은 확률이 흩어져 1 - P(BENIGN) 만 높아진 경우(실제 최다 득표 클래스는 BENIGN 인 경우) 오탐 방지
            boolean isAttack = rawAttackProb >= threshold
                    && (threshold < 0.45 || benignIdx < 0 || bestAtkProb >= benignProb);

            String candidateAttackLabel = bestAtkIdx >= 0 ? classes.get(bestAtkIdx) : "BENIGN";
            L4AttackOverride l4Override = null;

            if (applyDomainGuardrails && m.actualLabel == null) {
                int distinctPorts = m.srcIp != null
                        ? distinctPortsBySrc.getOrDefault(m.srcIp, Set.of()).size() : 0;
                String pairKey = (m.srcIp != null && m.dstIp != null) ? (m.srcIp + "->" + m.dstIp) : "";
                int pairFlows = !pairKey.isEmpty() ? pairFlowCounts.getOrDefault(pairKey, 1) : 1;
                int unansweredSyns = !pairKey.isEmpty() ? unansweredSynFlowsByPair.getOrDefault(pairKey, 0) : 0;

                // CICIDS2017 데이터셋(L7 위주)에 없는 L4 패킷 빌더(Colasoft/hping3/Scapy) 조작·SYN Flood·스캔 탐지
                l4Override = detectRawL4AttackFlow(m, distinctPorts, unansweredSyns, classes);
                if (l4Override != null) {
                    isAttack = true;
                } else if (isAttack && shouldSuppressLiveFalsePositive(
                        m, candidateAttackLabel, bestAtkProb, benignProb,
                        distinctPorts, pairFlows, isLiveCapture && !isSimCapture)) {
                    isAttack = false;
                }
            }

            int chosenIdx;
            double effectiveAttackProb;
            if (l4Override != null) {
                chosenIdx = l4Override.classIndex;
                effectiveAttackProb = Math.max(rawAttackProb, l4Override.attackProb);
            } else if (!isAttack && benignIdx >= 0) {
                chosenIdx = benignIdx;
                // 가드레일에 의해 정상으로 보정된 경우 대시보드 표시 확률도 일관되게 보정
                effectiveAttackProb = rawAttackProb >= threshold ? Math.min(rawAttackProb, threshold * 0.65) : rawAttackProb;
            } else {
                chosenIdx = bestAtkIdx >= 0 ? bestAtkIdx : 0;
                effectiveAttackProb = rawAttackProb;
            }

            String predictedLabel = classes.get(chosenIdx);
            double confidence = l4Override != null
                    ? effectiveAttackProb
                    : (!isAttack && benignIdx >= 0
                            ? Math.max(clamp01(proba[chosenIdx]), clamp01(1.0 - effectiveAttackProb))
                            : clamp01(proba[chosenIdx]));
            String verdict = isAttack ? "ATTACK" : "BENIGN";
            String severity = computeSeverity(isAttack, predictedLabel, effectiveAttackProb);

            Map<String, Double> probMap = new LinkedHashMap<>();
            if (l4Override != null) {
                double rem = clamp01(1.0 - effectiveAttackProb);
                for (int c = 0; c < classes.size(); c++) {
                    if (c == chosenIdx) {
                        probMap.put(classes.get(c), round4(effectiveAttackProb));
                    } else if (c == benignIdx) {
                        probMap.put(classes.get(c), round4(rem));
                    } else {
                        probMap.put(classes.get(c), 0.0);
                    }
                }
            } else {
                for (int c = 0; c < classes.size(); c++) {
                    probMap.put(classes.get(c), round4(proba[c]));
                }
            }

            predArray[i] = new FlowPrediction(
                    i, batchId, now,
                    m.flowId, m.timestamp, m.srcIp, m.srcPort, m.dstIp, m.dstPort, m.protocol,
                    isAttack, verdict, predictedLabel, m.actualLabel, severity,
                    round4(confidence), round4(effectiveAttackProb), probMap,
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

    private record L4AttackOverride(int classIndex, double attackProb) {
    }

    /**
     * 패킷 빌더(Colasoft / hping3 / Scapy / Nmap)로 주입되는 L4 조작 패킷 및 무응답 SYN 공격 Flow 판별.
     * 정상 OS TCP/IP 스택에서는 절대 발생하지 않는 헤더/핸드셰이크 위배 조건만 사용한다.
     */
    private static L4AttackOverride detectRawL4AttackFlow(
            RawMeta m,
            int distinctPortsFromSrc,
            int unansweredSynFlowsBetweenPair,
            List<String> classes) {

        int proto = m.protocol != null ? m.protocol : 0;
        if (proto != 6 && proto != 17) {
            return null;
        }
        int sp = m.srcPort != null ? m.srcPort : -1;
        int dp = m.dstPort != null ? m.dstPort : -1;

        int dosIdx = classIdxOrFallback(classes, "DoS");
        int scanIdx = classIdxOrFallback(classes, "PortScan");

        // 1. LAND 공격 패턴: 루프백이 아닌데 출발지 IP와 목적지 IP가 동일
        if (m.srcIp != null && m.srcIp.equals(m.dstIp) && !isLoopback(m.srcIp)) {
            return new L4AttackOverride(dosIdx, 0.94);
        }

        // 2. 비정상 포트 0 사용 (RFC 예약 포트 0으로 전송된 임의 조작 TCP/UDP 패킷)
        if (sp == 0 || dp == 0) {
            return new L4AttackOverride(scanIdx, 0.92);
        }

            if (proto == 6) {
                boolean hasExplicitFlags = !Double.isNaN(m.rawAckFlag);
                boolean noFlagsAtAll = hasExplicitFlags
                        && m.finFlag == 0.0 && m.synFlag == 0.0 && m.rstFlag == 0.0
                        && m.pshFlag == 0.0 && m.ackFlag == 0.0 && m.urgFlag == 0.0
                        && m.bwdPkts == 0.0 && m.totBytes == 0.0;
                boolean illegalSynCombo = m.synFlag >= 1.0 && (m.finFlag >= 1.0 || m.rstFlag >= 1.0) && m.bwdPkts == 0.0;
                boolean xmasScan = m.finFlag >= 1.0 && m.pshFlag >= 1.0 && m.urgFlag >= 1.0 && m.ackFlag == 0.0 && m.bwdPkts == 0.0;

            // 3. 비정상 TCP 플래그 조합 (NULL 스캔 / Xmas 스캔 / SYN+FIN 조작 패킷)
            if (noFlagsAtAll || xmasScan) {
                return new L4AttackOverride(scanIdx, 0.93);
            }
            if (illegalSynCombo) {
                return new L4AttackOverride(dosIdx, 0.93);
            }

            // 4. 무응답 연속 SYN 주입 / SYN Flood (정상 OS 백오프 재전송 한계인 5회를 넘어 ACK·응답 없이 SYN 만 반복 전송)
            if (m.bwdPkts == 0.0 && m.ackFlag == 0.0 && m.synFlag >= 1.0) {
                if (m.fwdPkts >= 6.0 || unansweredSynFlowsBetweenPair >= 10) {
                    double prob = m.fwdPkts >= 30.0 || unansweredSynFlowsBetweenPair >= 25 ? 0.96 : 0.89;
                    return new L4AttackOverride(dosIdx, prob);
                }
            }

            // 5. 다중 포트 스캔 프로브 Flow (단일 출발지가 10개 이상 포트를 순회하며 무응답/RST 프로브 전송)
            if (distinctPortsFromSrc >= 10 && m.totBytes <= 32.0 && (m.bwdPkts == 0.0 || m.rstFlag >= 1.0)) {
                return new L4AttackOverride(scanIdx, 0.91);
            }
        }

        return null;
    }

    private static int classIdxOrFallback(List<String> classes, String target) {
        int idx = classes.indexOf(target);
        if (idx >= 0) return idx;
        for (int i = 0; i < classes.size(); i++) {
            if (!"BENIGN".equals(classes.get(i))) return i;
        }
        return 0;
    }

    /**
     * 실환경(Windows / 로컬 루프백 / Wi-Fi) 실시간 캡처 및 PCAP 분석에서
     * CICIDS2017 실험실 환경과의 도메인 차이(MTU 64KB 루프백, OS 백그라운드 멀티캐스트, 단일 HTTPS 연결 등)로 발생하는 오탐을 억제한다.
     */
    private static boolean shouldSuppressLiveFalsePositive(
            RawMeta m,
            String candidateAttack,
            double bestAtkProb,
            double benignProb,
            int distinctPortsFromSrc,
            int pairFlows,
            boolean isRealNicLive) {

        double pkts = m.totPkts();
        double bytes = m.totBytes;
        double pps = m.flowPacketsPerSec != null ? m.flowPacketsPerSec : 0.0;

        // 1. 다중 클래스 분산 불확실성: 최고 공격 클래스 단일 확률이 45% 미만이면 신뢰 불가
        if (bestAtkProb < 0.45) {
            return true;
        }

        // 2. OS 표준 멀티캐스트 / 브로드캐스트 / 링크로컬 탐색 트래픽 (mDNS, SSDP, LLMNR, NBNS, DHCP, NTP)
        int proto = m.protocol != null ? m.protocol : 0;
        int dp = m.dstPort != null ? m.dstPort : 0;
        int sp = m.srcPort != null ? m.srcPort : 0;
        if (isMulticastBroadcastOrLinkLocal(m.dstIp) || isMulticastBroadcastOrLinkLocal(m.srcIp)) {
            if (pkts <= 100 && pps < 300.0) {
                return true;
            }
        }
        if (proto == 17 && (LOCAL_DISCOVERY_UDP_PORTS.contains(dp) || LOCAL_DISCOVERY_UDP_PORTS.contains(sp))) {
            if (pkts <= 80 && pps < 250.0) {
                return true;
            }
        }

        // 3. 로컬 루프백(127.0.0.1 / ::1) 개발 서버 · 대시보드 폴링 · 프로세스 간 IPC 트래픽
        //    루프백은 64KB 대형 세그먼트와 수 마이크로초 IAT 로 인해 이더넷 기반 CICIDS2017 트리와 분포가 다름.
        //    실제 다중 포트 스캔(>=6개 포트)이나 대량 연결 폭주(>=18개 Flow 또는 고빈도 소형 패킷 플러딩)가 아니면 정상 처리.
        if (isLoopback(m.srcIp) && isLoopback(m.dstIp)) {
            boolean portScanBehavior = distinctPortsFromSrc >= 6;
            boolean connectionBurst = pairFlows >= 18;
            double avgBytesPerPkt = pkts > 0 ? bytes / pkts : 0.0;
            boolean packetFlood = pps >= 800.0 && pkts >= 100 && avgBytesPerPkt < 100.0;
            if (!portScanBehavior && !connectionBurst && !packetFlood) {
                return true;
            }
        }

        // 4. PortScan 맥락 검증: 단일/소수 포트(1~4개) 정상 연결이면서 SYN->RST 거절 프로브가 아니면 포트 스캔이 아님
        if ("PortScan".equals(candidateAttack)) {
            boolean synRstProbe = m.synFlag >= 1.0 && m.rstFlag >= 1.0 && bytes <= 32.0 && pkts <= 4.0;
            if (distinctPortsFromSrc < 5 && !synRstProbe) {
                return true;
            }
        }

        // 5. 실제 로컬 NIC(Wi-Fi/Ethernet) 실시간 캡처에서의 일상적인 소량 웹(HTTPS/QUIC/HTTP) · DNS 클라이언트 통신 보호
        if (isRealNicLive) {
            boolean commonWebOrDns = dp == 443 || dp == 80 || dp == 53 || sp == 443 || sp == 80 || sp == 53;
            if (commonWebOrDns && pairFlows <= 4 && distinctPortsFromSrc < 5 && pps < 180.0 && pkts <= 60) {
                // 단일 일반 웹/DNS 소량 세션은 매우 높은 단일 공격 확신도(>=0.82)가 아닌 한 정상으로 유지
                if (bestAtkProb < 0.82) {
                    return true;
                }
            }
            // 페이로드 없는 소수 패킷 TCP 종료/Keep-Alive 잔여 연결이 DoS/DDoS/BruteForce 로 오분류되는 현상 억제
            if (bytes == 0.0 && pkts <= 6 && pairFlows <= 3 && distinctPortsFromSrc < 5 && m.rstFlag == 0.0) {
                return true;
            }
        }

        return false;
    }

    private static boolean isLoopback(String ip) {
        return ip != null && (ip.startsWith("127.") || "::1".equals(ip) || "0:0:0:0:0:0:0:1".equals(ip));
    }

    private static boolean isMulticastBroadcastOrLinkLocal(String ip) {
        if (ip == null || ip.isEmpty()) return false;
        if ("255.255.255.255".equals(ip) || ip.endsWith(".255") || ip.startsWith("169.254.")) {
            return true;
        }
        String lower = ip.toLowerCase(Locale.ROOT);
        if ((lower.startsWith("ff") || lower.startsWith("fe80:")) && lower.contains(":")) {
            return true;
        }
        int dot = ip.indexOf('.');
        if (dot > 0) {
            try {
                int first = Integer.parseInt(ip.substring(0, dot));
                return first >= 224 && first <= 239;
            } catch (NumberFormatException ignored) {
            }
        }
        return false;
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

    private static double rawDblAt(String[] fields, int idx) {
        if (idx < 0 || idx >= fields.length) return Double.NaN;
        return CsvReader.parseNumber(fields[idx]);
    }

    private static Double dblAt(String[] fields, int idx) {
        double v = rawDblAt(fields, idx);
        return Double.isNaN(v) ? null : round2(v);
    }

    private static double zeroIfNan(double v) {
        return Double.isNaN(v) ? 0.0 : v;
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
            Double flowPacketsPerSec,
            double fwdPkts,
            double bwdPkts,
            double totBytes,
            double finFlag,
            double synFlag,
            double rstFlag,
            double pshFlag,
            double ackFlag,
            double rawAckFlag,
            double urgFlag) {

        double totPkts() {
            return fwdPkts + bwdPkts;
        }
    }
}
