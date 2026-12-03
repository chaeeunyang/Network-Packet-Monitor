package com.capstone.detection.api;

import com.capstone.detection.api.dto.BatchDetectionResponse;
import com.capstone.detection.api.dto.BatchInfo;
import com.capstone.detection.api.dto.DashboardOverviewResponse;
import com.capstone.detection.api.dto.FlowPrediction;
import com.capstone.detection.api.dto.JsonFlowsRequest;
import com.capstone.detection.api.dto.PagedResponse;
import com.capstone.detection.capture.LivePacketCollectorService;
import com.capstone.detection.model.ModelManager;
import com.capstone.detection.model.ModelMetadata;
import com.capstone.detection.monitor.MonitorDatabase;
import com.capstone.detection.predict.CompatibilityReport;
import com.capstone.detection.predict.DetectionHistoryStore;
import com.capstone.detection.predict.DetectionService;
import jakarta.validation.Valid;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 침입 탐지 및 대시보드 연동 REST API.
 */
@RestController
@RequestMapping("/api/v1")
public class DetectionController {

    private final ModelManager modelManager;
    private final DetectionService detectionService;
    private final DetectionHistoryStore historyStore;
    private final LivePacketCollectorService collectorService;
    private final MonitorDatabase monitorDatabase;

    public DetectionController(ModelManager modelManager,
                               DetectionService detectionService,
                               DetectionHistoryStore historyStore,
                               LivePacketCollectorService collectorService,
                               MonitorDatabase monitorDatabase) {
        this.modelManager = modelManager;
        this.detectionService = detectionService;
        this.historyStore = historyStore;
        this.collectorService = collectorService;
        this.monitorDatabase = monitorDatabase;
    }

    /**
     * 서버 및 모델 준비 상태 확인.
     */
    @GetMapping("/health")
    public Map<String, Object> health() {
        ModelManager.LoadedModel loaded = modelManager.currentOrNull();
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("status", "UP");
        res.put("serverTime", Instant.now());
        res.put("modelReady", loaded != null);
        res.put("demoModel", loaded != null && loaded.metadata() != null && loaded.metadata().isDemo());
        res.put("modelVersion", loaded != null ? loaded.bundle().version() : null);
        res.put("totalProcessedFlows", historyStore.overallSummary().totalFlows());
        return res;
    }

    /**
     * 현재 로드된 모델의 상세 정보 및 평가 지표(Accuracy, Precision, Recall, F1, ROC-AUC).
     */
    @GetMapping("/model")
    public ModelMetadata modelInfo() {
        return modelManager.requireModel().metadata();
    }

    /**
     * 디스크(models/)에 새로 저장된 모델을 서버 재시작 없이 다시 로드한다.
     */
    @PostMapping("/model/reload")
    public Map<String, Object> reloadModel() {
        boolean ok = modelManager.reloadIfPresent();
        ModelManager.LoadedModel loaded = modelManager.currentOrNull();
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("reloaded", ok);
        res.put("modelVersion", loaded != null ? loaded.bundle().version() : null);
        res.put("demoModel", loaded != null && loaded.metadata() != null && loaded.metadata().isDemo());
        return res;
    }

    /**
     * CICFlowMeter CSV 파일의 컬럼 호환성만 사전 점검한다 (탐지 이력에 저장하지 않음).
     */
    @PostMapping(value = "/compat/check", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public CompatibilityReport checkCompatibility(@RequestParam("file") MultipartFile file) throws IOException {
        if (file.isEmpty()) {
            throw new IllegalArgumentException("업로드된 CSV 파일이 비어 있습니다.");
        }
        return detectionService.checkCompatibility(file.getInputStream());
    }

    /**
     * CICFlowMeter / CICIDS2017 CSV 파일을 업로드해 침입 탐지를 수행하고 대시보드 현황을 갱신한다.
     *
     * @param file        분석할 Flow CSV (.csv)
     * @param threshold   공격 판정 임계값 (기본 0.5)
     * @param returnLimit 응답 JSON 에 포함할 최대 개별 Flow 수 (기본 500, 전체는 /api/v1/results 로 페이지 조회)
     */
    @PostMapping(value = "/detect/csv", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public BatchDetectionResponse detectCsv(
            @RequestParam("file") MultipartFile file,
            @RequestParam(value = "threshold", required = false) Double threshold,
            @RequestParam(value = "returnLimit", defaultValue = "500") int returnLimit) throws IOException {
        if (file.isEmpty()) {
            throw new IllegalArgumentException("업로드된 CSV 파일이 비어 있습니다.");
        }
        return detectionService.detectCsv(
                file.getInputStream(),
                file.getOriginalFilename(),
                threshold,
                returnLimit,
                true);
    }

    /**
     * 실시간/소량 Flow 를 JSON 배열로 받아 침입 탐지를 수행한다.
     */
    @PostMapping(value = "/detect/flows", consumes = MediaType.APPLICATION_JSON_VALUE)
    public BatchDetectionResponse detectFlows(
            @Valid @RequestBody JsonFlowsRequest request,
            @RequestParam(value = "returnLimit", defaultValue = "500") int returnLimit) throws IOException {
        return detectionService.detectJsonFlows(request, returnLimit, true);
    }

    /**
     * 대시보드 메인 화면용 통합 현황 API.
     * 정상/공격 비율, 공격 유형별 분포, 심각도 분포, 상위 공격 출발지 IP, 최근 배치 및 최근 공격 알림을 한 번에 반환한다.
     */
    @GetMapping("/dashboard/overview")
    public DashboardOverviewResponse dashboardOverview(
            @RequestParam(value = "recentBatches", defaultValue = "10") int recentBatches,
            @RequestParam(value = "recentAlerts", defaultValue = "20") int recentAlerts,
            @RequestParam(value = "recentTraffic", defaultValue = "30") int recentTraffic,
            @RequestParam(value = "recentAnomalies", defaultValue = "20") int recentAnomalies) {
        ModelManager.LoadedModel loaded = modelManager.currentOrNull();
        return new DashboardOverviewResponse(
                Instant.now(),
                loaded != null,
                loaded != null && loaded.metadata() != null && loaded.metadata().isDemo(),
                loaded != null ? loaded.bundle().version() : null,
                collectorService.status(),
                loaded != null && loaded.metadata() != null ? loaded.metadata().summaryView() : null,
                historyStore.overallSummary(),
                monitorDatabase.getRecentTraffic(recentTraffic),
                monitorDatabase.getRecentAnomalies(recentAnomalies, null),
                historyStore.listBatches(recentBatches),
                historyStore.recentAlerts(recentAlerts));
    }

    /**
     * 탐지된 개별 Flow 목록 조회 (필터링 + 페이지네이션).
     */
    @GetMapping("/results")
    public PagedResponse<FlowPrediction> queryResults(
            @RequestParam(value = "onlyAttack", required = false) Boolean onlyAttack,
            @RequestParam(value = "label", required = false) String label,
            @RequestParam(value = "severity", required = false) String severity,
            @RequestParam(value = "srcIp", required = false) String srcIp,
            @RequestParam(value = "dstIp", required = false) String dstIp,
            @RequestParam(value = "batchId", required = false) String batchId,
            @RequestParam(value = "page", defaultValue = "0") int page,
            @RequestParam(value = "size", defaultValue = "50") int size) {
        return historyStore.query(onlyAttack, label, severity, srcIp, dstIp, batchId, page, size);
    }

    /**
     * 최근 탐지 배치(업로드) 목록 조회.
     */
    @GetMapping("/batches")
    public List<BatchInfo> listBatches(@RequestParam(value = "limit", defaultValue = "20") int limit) {
        return historyStore.listBatches(limit);
    }

    /**
     * 특정 배치의 상세 결과 조회.
     */
    @GetMapping("/batches/{batchId}")
    public ResponseEntity<BatchDetectionResponse> getBatch(@PathVariable String batchId) {
        BatchDetectionResponse batch = historyStore.getBatch(batchId);
        if (batch == null) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).build();
        }
        return ResponseEntity.ok(batch);
    }

    /**
     * 특정 배치의 탐지 결과 CSV 파일 다운로드.
     */
    @GetMapping("/batches/{batchId}/csv")
    public ResponseEntity<Resource> downloadBatchCsv(@PathVariable String batchId) {
        Path csvPath = detectionService.getBatchCsvPath(batchId);
        if (!Files.exists(csvPath)) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).build();
        }
        Resource resource = new FileSystemResource(csvPath);
        return ResponseEntity.ok()
                .contentType(MediaType.parseMediaType("text/csv; charset=UTF-8"))
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"detection-" + batchId + ".csv\"")
                .body(resource);
    }

    /**
     * 메모리에 누적된 대시보드 탐지 이력을 초기화한다 (시연/테스트 리셋용).
     */
    @PostMapping("/results/clear")
    public Map<String, Object> clearResults() {
        historyStore.clear();
        collectorService.resetStats();
        return Map.of("cleared", true, "timestamp", Instant.now());
    }
}
