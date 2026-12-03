package com.capstone.detection.api;

import com.capstone.detection.api.dto.PcapAnalysisResponse;
import com.capstone.detection.capture.CaptureStatus;
import com.capstone.detection.capture.LivePacketCollectorService;
import com.capstone.detection.capture.NetworkInterfaceInfo;
import com.capstone.detection.monitor.AnomalyEvent;
import com.capstone.detection.monitor.MonitorDatabase;
import com.capstone.detection.monitor.TrafficWindowStats;
import com.fasterxml.jackson.annotation.JsonAlias;
import com.fasterxml.jackson.annotation.JsonProperty;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 실시간 로컬 네트워크 패킷 수집, 트래픽 윈도우 통계, 이상 징후 조회, PCAP 파일 분석 API.
 *
 * <p>팀 레포(Network-Packet-Monitor)의 경로(/interfaces, /capture/start, /capture/stop, /status, /stats, /anomalies)와
 * 버전 경로(/api/v1/...)를 동시에 지원해 기존 대시보드 및 신규 대시보드 모두와 즉시 호환된다.</p>
 */
@RestController
public class LiveMonitorController {

    private final LivePacketCollectorService collectorService;
    private final MonitorDatabase monitorDatabase;

    public LiveMonitorController(LivePacketCollectorService collectorService,
                                 MonitorDatabase monitorDatabase) {
        this.collectorService = collectorService;
        this.monitorDatabase = monitorDatabase;
    }

    public record StartCaptureRequest(
            @JsonProperty("interface")
            @JsonAlias({"interfaceName", "iface"})
            String interfaceName,
            Boolean promiscuous) {
    }

    @GetMapping("/api/info")
    public Map<String, Object> root() {
        return Map.of(
                "project", "Network Packet Monitor & Intrusion Detection UI (Spring Boot)",
                "status", "running",
                "npcapAvailable", collectorService.isNpcapAvailable());
    }

    /**
     * 로컬 네트워크 어댑터(Wi-Fi, Ethernet, Loopback, Simulation) 목록 조회.
     */
    @GetMapping({"/interfaces", "/api/v1/interfaces"})
    public Map<String, List<NetworkInterfaceInfo>> interfaces() {
        return Map.of("interfaces", collectorService.listInterfaces());
    }

    /**
     * 선택한 네트워크 어댑터에서 실시간 패킷 수집 시작.
     */
    @PostMapping({"/capture/start", "/api/v1/capture/start"})
    public ResponseEntity<Map<String, Object>> startCapture(@RequestBody StartCaptureRequest request) {
        if (request == null || request.interfaceName() == null || request.interfaceName().isBlank()) {
            throw new IllegalArgumentException("interface 파라미터가 필요합니다 (예: {\"interface\": \"sim0\"}).");
        }
        boolean promisc = request.promiscuous() == null || request.promiscuous();
        boolean started = collectorService.startCapture(request.interfaceName(), promisc);
        if (!started) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(Map.of("status", "already_running", "detail", "Capture already running"));
        }
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("status", "started");
        res.put("interface", request.interfaceName());
        res.put("promiscuous", promisc);
        return ResponseEntity.ok(res);
    }

    /**
     * 실시간 패킷 수집 중지 및 잔여 Flow 분석 마감.
     */
    @PostMapping({"/capture/stop", "/api/v1/capture/stop"})
    public Map<String, String> stopCapture() {
        collectorService.stopCapture();
        return Map.of("status", "stopped");
    }

    /**
     * 현재 패킷 수집 상태 및 누적 카운터 조회.
     */
    @GetMapping({"/status", "/api/v1/capture/status"})
    public CaptureStatus status() {
        return collectorService.status();
    }

    /**
     * 최근 트래픽 윈도우 통계(PPS, BPS, TCP/UDP/ICMP/ARP 개수) 조회.
     */
    @GetMapping({"/stats", "/api/v1/stats"})
    public Map<String, List<TrafficWindowStats>> stats(
            @RequestParam(value = "limit", defaultValue = "100") int limit) {
        return Map.of("data", monitorDatabase.getRecentTraffic(limit));
    }

    /**
     * 최근 탐지된 통합 이상 징후(통계 급증 + IsolationForest + 스니핑 규칙 + CICIDS2017 ML 공격 Flow) 조회.
     */
    @GetMapping({"/anomalies", "/api/v1/anomalies"})
    public Map<String, List<AnomalyEvent>> anomalies(
            @RequestParam(value = "limit", defaultValue = "100") int limit,
            @RequestParam(value = "source", required = false) String source) {
        return Map.of("data", monitorDatabase.getRecentAnomalies(limit, source));
    }

    /**
     * 외부에서 수집한 PCAP 파일(.pcap)을 업로드해 Flow 조립 + 스니핑 의심 규칙 점검 + CICIDS2017 ML 탐지를 일괄 수행한다.
     */
    @PostMapping(value = "/api/v1/detect/pcap", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public PcapAnalysisResponse analyzePcap(
            @RequestParam("file") MultipartFile file,
            @RequestParam(value = "threshold", required = false) Double threshold,
            @RequestParam(value = "returnLimit", defaultValue = "500") int returnLimit) throws IOException {
        if (file.isEmpty()) {
            throw new IllegalArgumentException("업로드된 PCAP 파일이 비어 있습니다.");
        }
        Path temp = Files.createTempFile("upload-capture-", ".pcap");
        try {
            file.transferTo(temp);
            String name = file.getOriginalFilename() != null ? file.getOriginalFilename() : "uploaded.pcap";
            return collectorService.analyzePcapFile(temp, name, threshold, returnLimit);
        } finally {
            Files.deleteIfExists(temp);
        }
    }
}
