package com.capstone.detection.capture;

import com.capstone.detection.api.dto.BatchDetectionResponse;
import com.capstone.detection.api.dto.FlowPrediction;
import com.capstone.detection.api.dto.JsonFlowsRequest;
import com.capstone.detection.api.dto.PcapAnalysisResponse;
import com.capstone.detection.config.DetectionProperties;
import com.capstone.detection.monitor.AnomalyEvent;
import com.capstone.detection.monitor.MonitorDatabase;
import com.capstone.detection.monitor.SniffingRuleDetector;
import com.capstone.detection.monitor.TrafficWindowStats;
import com.capstone.detection.monitor.WindowAnomalyDetector;
import com.capstone.detection.predict.DetectionService;
import jakarta.annotation.PreDestroy;
import org.pcap4j.core.NotOpenException;
import org.pcap4j.core.PcapAddress;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.Packet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.io.EOFException;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 실시간 로컬 네트워크 패킷 수집 + Flow 조립 + 복합 이상 탐지(통계 + 스니핑 규칙 + CICIDS2017 ML) 오케스트레이터.
 */
@Service
public class LivePacketCollectorService {

    private static final Logger log = LoggerFactory.getLogger(LivePacketCollectorService.class);
    public static final String SIMULATOR_INTERFACE = "sim0";

    static {
        configureWindowsNpcapPath();
    }

    private final DetectionProperties properties;
    private final MonitorDatabase monitorDatabase;
    private final DetectionService detectionService;

    private final FlowAssembler flowAssembler;
    private final WindowAnomalyDetector windowDetector;
    private final SniffingRuleDetector sniffingDetector;

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicLong totalPackets = new AtomicLong();
    private final AtomicLong totalFlows = new AtomicLong();
    private final AtomicLong totalAnomalies = new AtomicLong();

    private volatile Thread workerThread;
    private volatile PcapHandle activeHandle;
    private volatile String currentInterface;
    private volatile boolean currentPromiscuous = true;
    private volatile String captureError;
    private volatile Instant startedAt;
    private volatile long lastWindowFlushNanos = System.nanoTime();
    private volatile Boolean cachedNpcapAvailable;
    private volatile List<NetworkInterfaceInfo> cachedInterfaces;
    private volatile long lastInterfaceRefreshMillis = 0L;

    // 현재 윈도우 카운터
    private final Object windowLock = new Object();
    private long winPackets, winBytes, winTcp, winUdp, winIcmp, winArp, winOther;
    private final List<Map<String, Object>> pendingFlows = new ArrayList<>();

    public LivePacketCollectorService(DetectionProperties properties,
                                      MonitorDatabase monitorDatabase,
                                      DetectionService detectionService) {
        this.properties = properties;
        this.monitorDatabase = monitorDatabase;
        this.detectionService = detectionService;
        this.flowAssembler = new FlowAssembler(
                properties.getFlowIdleTimeoutSeconds(),
                properties.getFlowMaxDurationSeconds());
        this.windowDetector = new WindowAnomalyDetector(
                properties.getMinBaselineSamples(),
                properties.getZScoreThreshold());
        this.sniffingDetector = new SniffingRuleDetector(
                properties.getPortScanDistinctPortsThreshold(),
                properties.getSynFloodCountThreshold());
        this.totalAnomalies.set(monitorDatabase.countAnomalies());
    }

    private static void configureWindowsNpcapPath() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (!os.contains("win")) {
            return;
        }
        Path npcapDir = Path.of("C:\\Windows\\System32\\Npcap");
        if (Files.isDirectory(npcapDir)) {
            String existing = System.getProperty("jna.library.path", "");
            if (!existing.contains("Npcap")) {
                String updated = existing.isBlank()
                        ? npcapDir.toString()
                        : npcapDir + File.pathSeparator + existing;
                System.setProperty("jna.library.path", updated);
            }
        }
    }

    public boolean isNpcapAvailable() {
        Boolean cached = this.cachedNpcapAvailable;
        if (cached != null) {
            return cached;
        }
        refreshNativeInterfacesWithTimeout();
        Boolean after = this.cachedNpcapAvailable;
        return after != null && after;
    }

    /**
     * 사용 가능한 로컬 네트워크 어댑터 목록을 조회한다 (Npcap 미설치/시연 환경용 sim0 포함).
     */
    public List<NetworkInterfaceInfo> listInterfaces() {
        long now = System.currentTimeMillis();
        List<NetworkInterfaceInfo> existing = this.cachedInterfaces;
        if (existing != null && (now - lastInterfaceRefreshMillis) < 30_000L) {
            return existing;
        }
        return refreshNativeInterfacesWithTimeout();
    }

    private synchronized List<NetworkInterfaceInfo> refreshNativeInterfacesWithTimeout() {
        long now = System.currentTimeMillis();
        if (cachedInterfaces != null && (now - lastInterfaceRefreshMillis) < 10_000L) {
            return cachedInterfaces;
        }
        List<NetworkInterfaceInfo> result = new ArrayList<>();
        java.util.concurrent.CompletableFuture<List<PcapNetworkInterface>> future =
                java.util.concurrent.CompletableFuture.supplyAsync(() -> {
                    try {
                        return Pcaps.findAllDevs();
                    } catch (Throwable t) {
                        throw new RuntimeException(t);
                    }
                });
        try {
            List<PcapNetworkInterface> devs = future.get(2500, java.util.concurrent.TimeUnit.MILLISECONDS);
            this.cachedNpcapAvailable = true;
            if (devs != null) {
                for (PcapNetworkInterface dev : devs) {
                    String name = dev.getName();
                    String desc = (dev.getDescription() != null && !dev.getDescription().isBlank())
                            ? dev.getDescription() : name;
                    boolean loop = dev.isLoopBack()
                            || name.toLowerCase(Locale.ROOT).contains("loopback");

                    String kind;
                    if (loop) {
                        kind = "Loopback";
                        desc = "로컬 루프백 (localhost)";
                    } else {
                        String norm = (desc + " " + name).toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
                        if (norm.contains("wifi") || norm.contains("wireless") || norm.contains("wlan") || norm.contains("80211")) {
                            kind = "Wi-Fi";
                        } else if (norm.contains("ethernet") || norm.contains("gigabit") || norm.contains("gbe") || norm.contains("lan")) {
                            kind = "Ethernet";
                        } else {
                            kind = "기타";
                        }
                    }

                    List<String> addrs = new ArrayList<>();
                    for (PcapAddress addr : dev.getAddresses()) {
                        if (addr.getAddress() != null) {
                            addrs.add(addr.getAddress().getHostAddress());
                        }
                    }
                    result.add(new NetworkInterfaceInfo(name, desc, kind, addrs, loop, dev.isUp()));
                }
            }
        } catch (Throwable t) {
            if (this.cachedNpcapAvailable == null) {
                this.cachedNpcapAvailable = false;
            }
            log.warn("네이티브 패킷 캡처 드라이버(Npcap/libpcap) 조회 지연 또는 불가: {}", t.getMessage());
        }

        // 시연/발표 및 Npcap 미설치 환경에서도 전 파이프라인을 즉시 검증할 수 있는 가상 인터페이스 제공
        result.add(new NetworkInterfaceInfo(
                SIMULATOR_INTERFACE,
                "가상 실시간 트래픽·스니핑·공격 시뮬레이터 (시연용)",
                "Simulation",
                List.of("192.168.10.100"),
                false,
                true));
        List<NetworkInterfaceInfo> immutable = List.copyOf(result);
        this.cachedInterfaces = immutable;
        this.lastInterfaceRefreshMillis = System.currentTimeMillis();
        return immutable;
    }

    /**
     * 선택한 인터페이스에서 실시간 패킷 수집을 시작한다.
     */
    public synchronized boolean startCapture(String interfaceName, boolean promiscuous) {
        if (running.get()) {
            return false;
        }
        if (interfaceName == null || interfaceName.isBlank()) {
            throw new IllegalArgumentException("네트워크 인터페이스 이름이 비어 있습니다.");
        }

        if (!SIMULATOR_INTERFACE.equalsIgnoreCase(interfaceName)) {
            List<NetworkInterfaceInfo> available = listInterfaces();
            boolean exists = available.stream().anyMatch(i -> i.name().equals(interfaceName));
            if (!exists) {
                throw new IllegalArgumentException("유효하지 않은 네트워크 인터페이스입니다: " + interfaceName);
            }
        }

        this.currentInterface = interfaceName;
        this.currentPromiscuous = promiscuous;
        this.captureError = null;
        this.startedAt = Instant.now();
        this.lastWindowFlushNanos = System.nanoTime();
        resetWindowCounters();
        running.set(true);

        Runnable loop = SIMULATOR_INTERFACE.equalsIgnoreCase(interfaceName)
                ? this::runSimulationLoop
                : () -> runNativeCaptureLoop(interfaceName, promiscuous);

        workerThread = new Thread(loop, "packet-collector-" + interfaceName);
        workerThread.setDaemon(true);
        workerThread.start();
        log.info("실시간 패킷 수집 시작: interface={}, promiscuous={}", interfaceName, promiscuous);
        return true;
    }

    /**
     * 실시간 패킷 수집을 중지하고 남아 있는 Flow 를 마감 처리한다.
     */
    @PreDestroy
    public synchronized void stopCapture() {
        if (!running.getAndSet(false)) {
            return;
        }
        PcapHandle handle = this.activeHandle;
        if (handle != null) {
            try {
                handle.breakLoop();
            } catch (NotOpenException ignored) {
            }
        }
        Thread t = this.workerThread;
        if (t != null) {
            try {
                t.join(3000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        List<Map<String, Object>> remaining = flowAssembler.flushAll();
        synchronized (windowLock) {
            pendingFlows.addAll(remaining);
        }
        double elapsedSec = Math.max(1.0, (System.nanoTime() - lastWindowFlushNanos) / 1e9);
        flushWindowAndAnalyze(elapsedSec);
        log.info("실시간 패킷 수집 중지 완료 (interface={})", currentInterface);
    }

    public CaptureStatus status() {
        return new CaptureStatus(
                running.get(),
                currentInterface,
                currentPromiscuous,
                isNpcapAvailable(),
                captureError,
                totalPackets.get(),
                totalFlows.get(),
                totalAnomalies.get(),
                flowAssembler.activeFlowCount(),
                startedAt);
    }

    /**
     * 오프라인 PCAP 파일을 읽어 Flow 조립 + 스니핑 규칙 탐지 + CICIDS2017 ML 분류를 일괄 수행한다.
     */
    public PcapAnalysisResponse analyzePcapFile(Path pcapFile,
                                                String sourceName,
                                                Double threshold,
                                                int returnLimit) throws IOException {
        FlowAssembler localAssembler = new FlowAssembler(
                properties.getFlowIdleTimeoutSeconds(),
                properties.getFlowMaxDurationSeconds());
        SniffingRuleDetector localSniffing = new SniffingRuleDetector(
                properties.getPortScanDistinctPortsThreshold(),
                properties.getSynFloodCountThreshold());

        List<Map<String, Object>> flows = new ArrayList<>();
        Map<String, Long> protoCounts = new LinkedHashMap<>();
        AtomicLong pktCount = new AtomicLong();

        java.util.function.Consumer<ParsedPacket> sink = parsed -> {
            pktCount.incrementAndGet();
            protoCounts.merge(parsed.protocolType(), 1L, Long::sum);
            localSniffing.observe(parsed);
            Map<String, Object> finished = localAssembler.accept(parsed);
            if (finished != null) {
                flows.add(finished);
            }
        };

        boolean readViaNative = false;
        if (isNpcapAvailable()) {
            try (PcapHandle handle = Pcaps.openOffline(pcapFile.toAbsolutePath().toString())) {
                while (true) {
                    try {
                        Packet pkt = handle.getNextPacketEx();
                        Timestamp ts = handle.getTimestamp();
                        long micros = ts != null
                                ? ts.getTime() * 1_000L + (ts.getNanos() % 1_000_000) / 1_000L
                                : System.currentTimeMillis() * 1_000L;
                        ParsedPacket parsed = PcapPacketParser.fromPcap4j(pkt, micros);
                        if (parsed != null) {
                            sink.accept(parsed);
                        }
                    } catch (EOFException e) {
                        break;
                    } catch (TimeoutException ignored) {
                    }
                }
                readViaNative = true;
            } catch (Throwable t) {
                log.info("네이티브 openOffline 대신 순수 Java PCAP 파서로 전환합니다: {}", t.getMessage());
            }
        }

        if (!readViaNative) {
            PcapPacketParser.readClassicPcapPureJava(pcapFile, sink);
        }

        flows.addAll(localAssembler.flushAll());
        String nowIso = Instant.now().toString();
        List<AnomalyEvent> ruleAlerts = localSniffing.flushWindow(nowIso);
        for (AnomalyEvent a : ruleAlerts) {
            monitorDatabase.saveAnomaly(a);
            totalAnomalies.incrementAndGet();
        }

        BatchDetectionResponse flowResponse = null;
        if (!flows.isEmpty()) {
            flowResponse = detectionService.detectJsonFlows(
                    new JsonFlowsRequest(sourceName, threshold, flows),
                    returnLimit,
                    true);
            recordFlowAnomalies(flowResponse.predictions(), nowIso);
        }

        return new PcapAnalysisResponse(
                sourceName,
                pktCount.get(),
                flows.size(),
                protoCounts,
                ruleAlerts,
                flowResponse);
    }

    public void resetStats() {
        totalPackets.set(0);
        totalFlows.set(0);
        totalAnomalies.set(0);
        windowDetector.reset();
        sniffingDetector.reset();
        monitorDatabase.clearAll();
    }

    // ---------------------------------------------------------------- 내부 루프

    private void runNativeCaptureLoop(String interfaceName, boolean promiscuous) {
        long windowNanos = Math.max(2, properties.getWindowSeconds()) * 1_000_000_000L;
        long lastFlush = System.nanoTime();

        try {
            PcapNetworkInterface nif = Pcaps.getDevByName(interfaceName);
            if (nif == null) {
                throw new IllegalStateException("인터페이스를 열 수 없습니다: " + interfaceName);
            }
            PcapNetworkInterface.PromiscuousMode mode = promiscuous
                    ? PcapNetworkInterface.PromiscuousMode.PROMISCUOUS
                    : PcapNetworkInterface.PromiscuousMode.NONPROMISCUOUS;

            try (PcapHandle handle = nif.openLive(65536, mode, 500)) {
                this.activeHandle = handle;
                while (running.get()) {
                    try {
                        Packet pkt = handle.getNextPacketEx();
                        Timestamp ts = handle.getTimestamp();
                        long micros = ts != null
                                ? ts.getTime() * 1_000L + (ts.getNanos() % 1_000_000) / 1_000L
                                : System.currentTimeMillis() * 1_000L;
                        ParsedPacket parsed = PcapPacketParser.fromPcap4j(pkt, micros);
                        if (parsed != null) {
                            ingestPacket(parsed);
                        }
                    } catch (TimeoutException ignored) {
                        // 타임아웃마다 윈도우 마감 여부 확인
                    } catch (EOFException e) {
                        break;
                    }

                    long now = System.nanoTime();
                    if (now - lastFlush >= windowNanos) {
                        double elapsedSec = (now - lastFlush) / 1e9;
                        flushWindowAndAnalyze(elapsedSec);
                        lastFlush = now;
                    }
                }
            }
        } catch (Throwable t) {
            if (running.get()) {
                this.captureError = "패킷 수집 오류 (Npcap 설치 및 관리자 권한 확인): " + t.getMessage();
                log.error("실시간 패킷 수집 오류", t);
            }
        } finally {
            this.activeHandle = null;
            running.set(false);
        }
    }

    /**
     * 시연/테스트용 가상 실시간 패킷 스트림 루프.
     * 평상시에는 정상 웹/DNS 패킷을 흘리다가 주기적으로 ARP 스푸핑, 포트 스캔, DDoS Flow 패킷을 생성한다.
     */
    private void runSimulationLoop() {
        Random rnd = new Random();
        long windowSec = Math.min(5, Math.max(2, properties.getWindowSeconds()));
        long windowNanos = windowSec * 1_000_000_000L;
        long lastFlush = System.nanoTime();
        int cycle = 0;

        // 초기 정상 게이트웨이 ARP 등록
        ingestPacket(new ParsedPacket(
                nowMicros(), "ARP", 0, 60, 0, 28,
                "192.168.10.1", 0, "192.168.10.100", 0,
                false, false, false, false, false, false, false, false, -1,
                true, "192.168.10.1", "aa:bb:cc:00:00:01", "192.168.10.100"));

        try {
            while (running.get()) {
                long baseMicros = nowMicros();
                // 정상 웹(HTTPS) 양방향 핸드셰이크 + 데이터 + FIN 정상 종료 패킷 생성
                int srcPort = 40000 + rnd.nextInt(15000);
                String clientIp = "192.168.10." + (10 + rnd.nextInt(15));
                ingestPacket(new ParsedPacket(baseMicros, "TCP", 6, 74, 0, 32,
                        clientIp, srcPort, "192.168.10.100", 443,
                        false, true, false, false, false, false, false, false, 64240,
                        false, null, null, null));
                ingestPacket(new ParsedPacket(baseMicros + 1200, "TCP", 6, 74, 0, 32,
                        "192.168.10.100", 443, clientIp, srcPort,
                        false, true, false, false, true, false, false, false, 65535,
                        false, null, null, null));
                ingestPacket(new ParsedPacket(baseMicros + 3500, "TCP", 6, 380, 340, 20,
                        clientIp, srcPort, "192.168.10.100", 443,
                        false, false, false, true, true, false, false, false, 512,
                        false, null, null, null));
                ingestPacket(new ParsedPacket(baseMicros + 18500, "TCP", 6, 1260, 1220, 20,
                        "192.168.10.100", 443, clientIp, srcPort,
                        false, false, false, true, true, false, false, false, 512,
                        false, null, null, null));
                ingestPacket(new ParsedPacket(baseMicros + 45000, "TCP", 6, 54, 0, 20,
                        clientIp, srcPort, "192.168.10.100", 443,
                        true, false, false, false, true, false, false, false, 512,
                        false, null, null, null));
                ingestPacket(new ParsedPacket(baseMicros + 46200, "TCP", 6, 54, 0, 20,
                        "192.168.10.100", 443, clientIp, srcPort,
                        true, false, false, false, true, false, false, false, 512,
                        false, null, null, null));

                cycle++;
                // 매 45 사이클(약 9초)마다 포트 스캔 시뮬레이션
                if (cycle % 45 == 20) {
                    for (int p = 20; p < 42; p++) {
                        ingestPacket(new ParsedPacket(baseMicros + p * 20L, "TCP", 6, 60, 0, 24,
                                "203.0.113.77", 52000 + p, "192.168.10.100", p,
                                false, true, false, false, false, false, false, false, 1024,
                                false, null, null, null));
                        ingestPacket(new ParsedPacket(baseMicros + p * 20L + 15L, "TCP", 6, 54, 0, 20,
                                "192.168.10.100", p, "203.0.113.77", 52000 + p,
                                false, false, true, false, true, false, false, false, 0,
                                false, null, null, null));
                    }
                }
                // 매 75 사이클(약 15초)마다 ARP 스푸핑(패킷 스니핑 의심) 시뮬레이션
                if (cycle % 75 == 35) {
                    String spoofMac = (cycle / 40) % 2 == 0 ? "de:ad:be:ef:99:99" : "aa:bb:cc:00:00:01";
                    ingestPacket(new ParsedPacket(baseMicros, "ARP", 0, 60, 0, 28,
                            "192.168.10.1", 0, "192.168.10.100", 0,
                            false, false, false, false, false, false, false, false, -1,
                            true, "192.168.10.1", spoofMac, "192.168.10.100"));
                }

                Thread.sleep(200);

                long now = System.nanoTime();
                if (now - lastFlush >= windowNanos) {
                    flushWindowAndAnalyze((now - lastFlush) / 1e9);
                    lastFlush = now;
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            running.set(false);
        }
    }

    private void ingestPacket(ParsedPacket pkt) {
        totalPackets.incrementAndGet();
        sniffingDetector.observe(pkt);
        Map<String, Object> completedFlow = flowAssembler.accept(pkt);

        synchronized (windowLock) {
            winPackets++;
            winBytes += pkt.packetLength();
            switch (pkt.protocolType()) {
                case "TCP" -> winTcp++;
                case "UDP" -> winUdp++;
                case "ICMP" -> winIcmp++;
                case "ARP" -> winArp++;
                default -> winOther++;
            }
            if (completedFlow != null) {
                pendingFlows.add(completedFlow);
            }
        }
    }

    private void flushWindowAndAnalyze(double elapsedSeconds) {
        this.lastWindowFlushNanos = System.nanoTime();
        double safeElapsed = Math.max(elapsedSeconds, 0.001);
        String nowIso = Instant.now().toString();

        List<Map<String, Object>> expired = flowAssembler.flushExpired(nowMicros());
        long pkts, bytes, tcp, udp, icmp, arp, other;
        List<Map<String, Object>> flowsToClassify;

        synchronized (windowLock) {
            pkts = winPackets;
            bytes = winBytes;
            tcp = winTcp;
            udp = winUdp;
            icmp = winIcmp;
            arp = winArp;
            other = winOther;
            pendingFlows.addAll(expired);
            flowsToClassify = new ArrayList<>(pendingFlows);
            resetWindowCounters();
        }

        double pps = Math.round((pkts / safeElapsed) * 100.0) / 100.0;
        double bps = Math.round((bytes * 8.0 / safeElapsed) * 100.0) / 100.0;

        TrafficWindowStats stats = new TrafficWindowStats(
                null, nowIso, pkts, bytes, pps, bps,
                tcp, udp, icmp, arp, other,
                flowAssembler.activeFlowCount(),
                flowsToClassify.size());
        monitorDatabase.saveTraffic(stats);

        // 1. 통계 + IsolationForest 이상 탐지
        List<AnomalyEvent> statAnomalies = windowDetector.analyze(stats);
        for (AnomalyEvent a : statAnomalies) {
            monitorDatabase.saveAnomaly(a);
            totalAnomalies.incrementAndGet();
        }

        // 2. 패킷 스니핑·정찰 규칙 탐지
        List<AnomalyEvent> ruleAnomalies = sniffingDetector.flushWindow(nowIso);
        for (AnomalyEvent a : ruleAnomalies) {
            monitorDatabase.saveAnomaly(a);
            totalAnomalies.incrementAndGet();
        }

        // 3. 조립된 Flow 들을 CICIDS2017 Random Forest 모델로 분류
        if (!flowsToClassify.isEmpty()) {
            totalFlows.addAndGet(flowsToClassify.size());
            try {
                BatchDetectionResponse batch = detectionService.detectJsonFlows(
                        new JsonFlowsRequest("live-" + currentInterface, null, flowsToClassify),
                        flowsToClassify.size(),
                        true);
                recordFlowAnomalies(batch.predictions(), nowIso);
            } catch (Exception e) {
                log.warn("실시간 Flow ML 분류 중 오류: {}", e.getMessage());
            }
        }
    }

    private void recordFlowAnomalies(List<FlowPrediction> predictions, String fallbackTimestamp) {
        if (predictions == null) return;
        for (FlowPrediction p : predictions) {
            if (!p.isAttack()) continue;
            String desc = String.format("CICIDS2017 모델이 공격 Flow 탐지 [%s]: %s:%s → %s:%s (확률 %.1f%%)",
                    p.predictedLabel(),
                    p.srcIp() != null ? p.srcIp() : "?",
                    p.srcPort() != null ? p.srcPort() : "?",
                    p.dstIp() != null ? p.dstIp() : "?",
                    p.dstPort() != null ? p.dstPort() : "?",
                    p.attackProbability() * 100.0);
            AnomalyEvent ev = new AnomalyEvent(
                    null,
                    p.timestamp() != null ? p.timestamp() : fallbackTimestamp,
                    "FLOW_" + p.predictedLabel().toUpperCase(Locale.ROOT),
                    p.severity(),
                    desc,
                    "CICIDS_RF_FLOW",
                    p.srcIp(),
                    p.dstIp(),
                    p.dstPort(),
                    p.attackProbability());
            monitorDatabase.saveAnomaly(ev);
            totalAnomalies.incrementAndGet();
        }
    }

    private void resetWindowCounters() {
        winPackets = 0;
        winBytes = 0;
        winTcp = 0;
        winUdp = 0;
        winIcmp = 0;
        winArp = 0;
        winOther = 0;
        pendingFlows.clear();
    }

    private static long nowMicros() {
        return System.currentTimeMillis() * 1_000L;
    }
}
