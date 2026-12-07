package com.capstone.detection;

import com.capstone.detection.api.dto.BatchDetectionResponse;
import com.capstone.detection.api.dto.JsonFlowsRequest;
import com.capstone.detection.api.dto.PagedResponse;
import com.capstone.detection.capture.FlowAssembler;
import com.capstone.detection.capture.ParsedPacket;
import com.capstone.detection.model.ModelManager;
import com.capstone.detection.monitor.AnomalyEvent;
import com.capstone.detection.monitor.SniffingRuleDetector;
import com.capstone.detection.monitor.TrafficWindowStats;
import com.capstone.detection.monitor.WindowAnomalyDetector;
import com.capstone.detection.predict.CompatibilityReport;
import com.capstone.detection.predict.DetectionHistoryStore;
import com.capstone.detection.predict.DetectionService;
import org.junit.jupiter.api.Test;
import org.pcap4j.packet.EthernetPacket;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.IpV4Rfc791Tos;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UnknownPacket;
import org.pcap4j.packet.namednumber.EtherType;
import org.pcap4j.packet.namednumber.IpNumber;
import org.pcap4j.packet.namednumber.IpVersion;
import org.pcap4j.packet.namednumber.TcpPort;
import org.pcap4j.util.MacAddress;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import java.io.ByteArrayOutputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
class DetectionApplicationTests {

    private static Path tempRoot;

    @DynamicPropertySource
    static void configureTempDirs(DynamicPropertyRegistry registry) throws Exception {
        tempRoot = Files.createTempDirectory("detection-test-");
        registry.add("detection.model-dir", () -> tempRoot.resolve("models").toString());
        registry.add("detection.report-dir", () -> tempRoot.resolve("reports").toString());
        registry.add("detection.result-dir", () -> tempRoot.resolve("results").toString());
        registry.add("detection.sample-dir", () -> tempRoot.resolve("sample-data").toString());
        registry.add("detection.db-path", () -> tempRoot.resolve("data").resolve("network_monitor.db").toString());
        registry.add("detection.window-seconds", () -> "2");
        registry.add("detection.auto-bootstrap-demo", () -> "true");
    }

    @Autowired
    private WebApplicationContext webApplicationContext;

    @Autowired
    private ModelManager modelManager;

    @Autowired
    private DetectionService detectionService;

    @Autowired
    private DetectionHistoryStore historyStore;

    @Test
    void endToEndBootstrapAndDashboardApiFlow() throws Exception {
        MockMvc mvc = MockMvcBuilders.webAppContextSetup(webApplicationContext).build();

        assertThat(modelManager.isReady()).isTrue();
        assertThat(modelManager.requireModel().metadata().evaluation().accuracy()).isGreaterThan(0.90);

        mvc.perform(get("/api/v1/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"))
                .andExpect(jsonPath("$.modelReady").value(true));

        mvc.perform(get("/index.html"))
                .andExpect(status().isOk());

        mvc.perform(get("/api/info"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("running"));

        // CICFlowMeter 별칭 CSV 업로드 검증
        Path captureCsv = tempRoot.resolve("sample-data").resolve("sample_cicflowmeter_capture.csv");
        CompatibilityReport compat = detectionService.checkCompatibility(captureCsv);
        assertThat(compat.compatible()).isTrue();

        MockMultipartFile csvFile = new MockMultipartFile(
                "file", "capture.csv", "text/csv", Files.readAllBytes(captureCsv));

        mvc.perform(multipart("/api/v1/detect/csv").file(csvFile).param("returnLimit", "20"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.summary.totalFlows").value(200))
                .andExpect(jsonPath("$.returnedPredictions").value(20));

        // 대시보드 통합 현황 검증
        mvc.perform(get("/api/v1/dashboard/overview"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.modelReady").value(true))
                .andExpect(jsonPath("$.captureStatus").exists())
                .andExpect(jsonPath("$.trafficSummary.totalFlows").isNumber());

        PagedResponse<?> attackPage = historyStore.query(true, null, null, null, null, null, 0, 10);
        assertThat(attackPage.totalElements()).isGreaterThan(0);
    }

    @Test
    void liveCaptureSimulationAndSqliteEndpointsWork() throws Exception {
        MockMvc mvc = MockMvcBuilders.webAppContextSetup(webApplicationContext).build();

        mvc.perform(get("/interfaces"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.interfaces").isArray());

        mvc.perform(post("/capture/start")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"interface\": \"sim0\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("started"));

        Thread.sleep(650);

        mvc.perform(get("/status"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.running").value(true))
                .andExpect(jsonPath("$.interface").value("sim0"));

        mvc.perform(post("/capture/stop"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("stopped"));

        mvc.perform(get("/stats"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data").isNotEmpty())
                .andExpect(jsonPath("$.data[0].packet_count").isNumber());

        mvc.perform(get("/anomalies"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data").isArray());
    }

    @Test
    void sniffingRuleAndWindowStatisticalDetectorsCatchThreatsWithoutFalsePositives() {
        // 1. 정상 서버 응답 패킷(443 -> 다수 클라이언트 임시 포트 ACK) 및 mDNS 멀티캐스트는 포트 스캔으로 오탐되면 안 됨
        SniffingRuleDetector sniffing = new SniffingRuleDetector(10, 30);
        for (int i = 0; i < 20; i++) {
            sniffing.observe(new ParsedPacket(1_000 + i, "TCP", 6, 1200, 1140, 20,
                    "142.250.196.110", 443, "192.168.1.10", 50000 + i,
                    false, false, false, true, true, false, false, false, 512,
                    false, null, null, null));
            sniffing.observe(new ParsedPacket(2_000 + i, "UDP", 17, 90, 50, 20,
                    "192.168.1.10", 5353, "224.0.0.251", 5353,
                    false, false, false, false, false, false, false, false, -1,
                    false, null, null, null));
        }
        assertThat(sniffing.flushWindow("2026-12-05T00:00:00Z")).isEmpty();

        // 2. 실제 ARP 스푸핑 + SYN 포트 스캔은 정확히 탐지해야 함
        sniffing.observe(new ParsedPacket(3_000, "ARP", 0, 60, 0, 28,
                "192.168.1.1", 0, "192.168.1.10", 0,
                false, false, false, false, false, false, false, false, -1,
                true, "192.168.1.1", "aa:bb:cc:00:00:01", "192.168.1.10"));
        sniffing.observe(new ParsedPacket(4_000, "ARP", 0, 60, 0, 28,
                "192.168.1.1", 0, "192.168.1.10", 0,
                false, false, false, false, false, false, false, false, -1,
                true, "192.168.1.1", "de:ad:be:ef:11:22", "192.168.1.10"));

        for (int port = 1; port <= 15; port++) {
            sniffing.observe(new ParsedPacket(5_000 + port, "TCP", 6, 60, 0, 20,
                    "203.0.113.9", 40000 + port, "192.168.1.10", port,
                    false, true, false, false, false, false, false, false, 1024,
                    false, null, null, null));
        }

        List<AnomalyEvent> ruleAlerts = sniffing.flushWindow("2026-12-05T00:00:10Z");
        assertThat(ruleAlerts).extracting(AnomalyEvent::anomalyType)
                .contains("ARP_SPOOFING_SUSPECT", "PORT_SCAN_SUSPECT");

        // 3. 유휴 구간 후 일반 웹 브라우징(80 PPS, 1.5 Mbps)은 급증/IsolationForest 오탐이 없어야 함
        WindowAnomalyDetector winDetector = new WindowAnomalyDetector(8, 3.5);
        for (int i = 0; i < 35; i++) {
            double pps = 5.0 + (i % 4);
            assertThat(winDetector.analyze(new TrafficWindowStats(
                    null, "2026-12-05T00:00:00Z", 50, 8000, pps, pps * 1200, 40, 10, 0, 0, 0, 3, 2))).isEmpty();
        }
        assertThat(winDetector.analyze(new TrafficWindowStats(
                null, "2026-12-05T00:00:30Z", 800, 180000, 80.0, 1_500_000.0, 700, 100, 0, 0, 0, 12, 10))).isEmpty();

        // 4. 실제 대량 트래픽 폭주(800 PPS, 25 Mbps)는 정확히 PPS_SPIKE / BPS_SPIKE 탐지
        List<AnomalyEvent> spikeAlerts = winDetector.analyze(new TrafficWindowStats(
                null, "2026-12-05T00:01:00Z", 8000, 3_125_000, 800.0, 25_000_000.0, 7900, 100, 0, 0, 0, 80, 60));
        assertThat(spikeAlerts).extracting(AnomalyEvent::anomalyType)
                .contains("PPS_SPIKE", "BPS_SPIKE");
    }

    @Test
    void offlinePcapUploadAssemblesFlowsAndClassifies() throws Exception {
        MockMvc mvc = MockMvcBuilders.webAppContextSetup(webApplicationContext).build();

        byte[] pcapBytes = buildMinimalTcpPcap();
        MockMultipartFile pcapFile = new MockMultipartFile(
                "file", "test_capture.pcap", "application/vnd.tcpdump.pcap", pcapBytes);

        mvc.perform(multipart("/api/v1/detect/pcap").file(pcapFile))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.parsedPackets").value(3))
                .andExpect(jsonPath("$.assembledFlows").value(1))
                .andExpect(jsonPath("$.flowDetection.summary.totalFlows").value(1));
    }

    @Test
    void flowAssemblerMatchesCicflowmeterConventionsAndFiltersMidStreamOrphans() {
        FlowAssembler assembler = new FlowAssembler(15, 60);

        // 1. 정상 TCP 양방향 연결 + 종료 직후 후속 ACK 흡수 검증
        assertThat(assembler.accept(new ParsedPacket(1_000_000L, "TCP", 6, 74, 20, 20,
                "192.168.0.5", 50123, "93.184.216.34", 80,
                false, true, false, false, false, false, false, false, 64240,
                false, null, null, null))).isNull();
        assertThat(assembler.accept(new ParsedPacket(1_050_000L, "TCP", 6, 560, 500, 20,
                "93.184.216.34", 80, "192.168.0.5", 50123,
                false, false, false, true, true, false, false, false, 28960,
                false, null, null, null))).isNull();
        assertThat(assembler.accept(new ParsedPacket(1_090_000L, "TCP", 6, 54, 0, 20,
                "192.168.0.5", 50123, "93.184.216.34", 80,
                true, false, false, false, true, false, false, false, 512,
                false, null, null, null))).isNull();
        assertThat(assembler.accept(new ParsedPacket(1_095_000L, "TCP", 6, 54, 0, 20,
                "93.184.216.34", 80, "192.168.0.5", 50123,
                true, false, false, false, true, false, false, false, 512,
                false, null, null, null))).isNull();
        // 마지막 ACK 패킷도 별도 고아 Flow 로 쪼개지지 않고 동일 Flow 에 흡수됨
        assertThat(assembler.accept(new ParsedPacket(1_100_000L, "TCP", 6, 54, 0, 20,
                "192.168.0.5", 50123, "93.184.216.34", 80,
                false, false, false, false, true, false, false, false, 512,
                false, null, null, null))).isNull();

        List<Map<String, Object>> expired = assembler.flushExpired(3_000_000L);
        assertThat(expired).hasSize(1);
        Map<String, Object> done = expired.getFirst();
        assertThat(done.get("Total Fwd Packets")).isEqualTo(3.0);
        assertThat(done.get("Total Backward Packets")).isEqualTo(2.0);
        assertThat(done.get("Flow Duration")).isEqualTo(100_000.0);
        assertThat(done.get("FIN Flag Count")).isEqualTo(1.0); // 이진 존재 여부(0/1)

        // 2. UDP 단방향 Flow 는 Init_Win_bytes 가 0이 아니라 -1.0 으로 유지되어야 함
        assembler.accept(new ParsedPacket(4_000_000L, "UDP", 17, 82, 42, 20,
                "192.168.0.5", 55111, "8.8.8.8", 53,
                false, false, false, false, false, false, false, false, -1,
                false, null, null, null));
        Map<String, Object> udpFlow = assembler.flushAll().getFirst();
        assertThat(udpFlow.get("Init_Win_bytes_forward")).isEqualTo(-1.0);
        assertThat(udpFlow.get("Init_Win_bytes_backward")).isEqualTo(-1.0);

        // 3. 캡처 시작 전 기존 연결의 순수 Keep-Alive 0바이트 단편은 필터링되어야 함
        assembler.accept(new ParsedPacket(5_000_000L, "TCP", 6, 54, 0, 20,
                "192.168.0.5", 51234, "142.250.196.110", 443,
                false, false, false, false, true, false, false, false, 512,
                false, null, null, null));
        assertThat(assembler.flushAll()).isEmpty();
    }

    @Test
    void loopbackAndNormalLiveFlowsAreClassifiedAsBenign() throws Exception {
        BatchDetectionResponse loopbackRes = detectionService.detectJsonFlows(
                new JsonFlowsRequest("live-\\Device\\NPF_Loopback", 0.5, List.of(
                        Map.ofEntries(
                                Map.entry("src_ip", "127.0.0.1"), Map.entry("src_port", 51234),
                                Map.entry("dst_ip", "127.0.0.1"), Map.entry("dst_port", 8080),
                                Map.entry("Protocol", 6), Map.entry("Flow Duration", 25_000_000),
                                Map.entry("tot_fwd_pkts", 12), Map.entry("tot_bwd_pkts", 12),
                                Map.entry("totlen_fwd_pkts", 2400), Map.entry("totlen_bwd_pkts", 48000),
                                Map.entry("flow_byts_s", 2016.0), Map.entry("flow_pkts_s", 0.96)),
                        Map.ofEntries(
                                Map.entry("src_ip", "192.168.100.1"), Map.entry("src_port", 137),
                                Map.entry("dst_ip", "192.168.100.255"), Map.entry("dst_port", 137),
                                Map.entry("Protocol", 17), Map.entry("Flow Duration", 15_000_000),
                                Map.entry("tot_fwd_pkts", 6), Map.entry("tot_bwd_pkts", 0),
                                Map.entry("totlen_fwd_pkts", 300), Map.entry("totlen_bwd_pkts", 0),
                                Map.entry("flow_byts_s", 20.0), Map.entry("flow_pkts_s", 0.4)))),
                10,
                false);
        assertThat(loopbackRes.summary().attackCount()).isZero();
        assertThat(loopbackRes.summary().benignCount()).isEqualTo(2);
    }

    @Test
    void jsonServiceHandlesMissingColumnsGracefully() throws Exception {
        BatchDetectionResponse res = detectionService.detectJsonFlows(
                new JsonFlowsRequest("minimal-test", 0.5, List.of(
                        Map.of("src_ip", "192.168.10.12", "dst_port", 443, "Flow Duration", 95000))),
                10,
                false);
        assertThat(res.summary().totalFlows()).isEqualTo(1);
        assertThat(res.imputedCells()).isGreaterThan(0);
    }

    @Test
    void realCicids2017ModelClassifiesNormalLocalAndAttackTrafficCorrectly() throws Exception {
        Path realModelDir = Path.of("models");
        if (!Files.exists(realModelDir.resolve("detection-model.ser"))) {
            return;
        }
        com.capstone.detection.config.DetectionProperties realProps =
                new com.capstone.detection.config.DetectionProperties();
        realProps.setModelDir(realModelDir.toString());
        realProps.setResultDir(tempRoot.resolve("real-results").toString());
        realProps.setSaveResultFiles(false);

        ModelManager realMgr = new ModelManager(realProps);
        assertThat(realMgr.reloadIfPresent()).isTrue();
        assertThat(realMgr.requireModel().metadata().isDemo()).isFalse();

        DetectionService realSvc = new DetectionService(realMgr, new DetectionHistoryStore(realProps), realProps);

        // 1. 실제 CICIDS2017 샘플 캡처 CSV (250건: BENIGN 180 + 공격 70) 검증
        Path realSampleCsv = Path.of("sample-data", "sample_cicflowmeter_capture.csv");
        try (var in = Files.newInputStream(realSampleCsv)) {
            BatchDetectionResponse csvRes = realSvc.detectCsv(in, "sample_cicflowmeter_capture.csv", 0.5, 300, false);
            long fpOnBenign = csvRes.predictions().stream()
                    .filter(p -> "BENIGN".equals(p.actualLabel()) && p.isAttack())
                    .count();
            assertThat(fpOnBenign).isLessThanOrEqualTo(1L);
            assertThat(csvRes.summary().attackCount()).isGreaterThanOrEqualTo(65L);
        }

        // 2. 기존에 오탐이 발생했던 로컬 루프백 및 Wi-Fi 정상 트래픽 패턴 검증 -> 공격 0건이어야 함
        BatchDetectionResponse liveWifi = realSvc.detectJsonFlows(
                new JsonFlowsRequest("live-\\Device\\NPF_{6082A6C7}", 0.5, List.of(
                        Map.ofEntries(
                                Map.entry("src_ip", "119.203.232.145"), Map.entry("src_port", 51820),
                                Map.entry("dst_ip", "142.251.157.4"), Map.entry("dst_port", 443),
                                Map.entry("Protocol", 17), Map.entry("Flow Duration", 13_819_805),
                                Map.entry("tot_fwd_pkts", 8), Map.entry("tot_bwd_pkts", 7),
                                Map.entry("totlen_fwd_pkts", 1280), Map.entry("totlen_bwd_pkts", 2000),
                                Map.entry("flow_byts_s", 237.27), Map.entry("flow_pkts_s", 1.09),
                                Map.entry("Init_Win_bytes_forward", -1), Map.entry("Init_Win_bytes_backward", -1)),
                        Map.ofEntries(
                                Map.entry("src_ip", "119.203.232.145"), Map.entry("src_port", 64598),
                                Map.entry("dst_ip", "3.1.136.2"), Map.entry("dst_port", 443),
                                Map.entry("Protocol", 6), Map.entry("Flow Duration", 1_234_687),
                                Map.entry("tot_fwd_pkts", 18), Map.entry("tot_bwd_pkts", 19),
                                Map.entry("totlen_fwd_pkts", 1450), Map.entry("totlen_bwd_pkts", 17528),
                                Map.entry("flow_byts_s", 15370.7), Map.entry("flow_pkts_s", 29.97),
                                Map.entry("Init_Win_bytes_forward", 64240), Map.entry("Init_Win_bytes_backward", 512),
                                Map.entry("PSH Flag Count", 1)))),
                10,
                false);
        assertThat(liveWifi.summary().attackCount()).isZero();

        // 3. Colasoft Packet Builder 조작 패킷(포트 0 / LAND) 및 저속·연속 무응답 SYN 주입(203.0.113.50 -> 80)은 ATTACK 으로 즉시 탐지되어야 함
        FlowAssembler colasoftAssembler = new FlowAssembler(15, 60);
        // (a) 기본 포트 0 + NULL 플래그 패킷 1개
        colasoftAssembler.accept(new ParsedPacket(1_000_000L, "TCP", 6, 54, 0, 20,
                "59.27.54.248", 0, "59.27.54.248", 0,
                false, false, false, false, false, false, false, false, 65532,
                false, null, null, null));
        // (b) 1초 간격 무응답 SYN 10개 (203.0.113.50:45000 -> 59.27.54.248:80)
        for (int k = 0; k < 10; k++) {
            colasoftAssembler.accept(new ParsedPacket(2_000_000L + k * 1_000_000L, "TCP", 6, 54, 0, 20,
                    "203.0.113.50", 45000, "59.27.54.248", 80,
                    false, true, false, false, false, false, false, false, 65532,
                    false, null, null, null));
        }
        List<Map<String, Object>> craftedFlows = colasoftAssembler.flushAll();
        BatchDetectionResponse craftedRes = realSvc.detectJsonFlows(
                new JsonFlowsRequest("live-\\Device\\NPF_{6082A6C7}", 0.5, craftedFlows),
                10,
                false);
        assertThat(craftedRes.summary().attackCount()).isEqualTo(2L);
    }

    private static byte[] buildMinimalTcpPcap() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteBuffer gh = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
        gh.putInt(0xa1b2c3d4);
        gh.putShort((short) 2);
        gh.putShort((short) 4);
        gh.putInt(0);
        gh.putInt(0);
        gh.putInt(65535);
        gh.putInt(1); // Ethernet DLT
        out.write(gh.array());

        Inet4Address client = (Inet4Address) InetAddress.getByName("192.168.10.15");
        Inet4Address server = (Inet4Address) InetAddress.getByName("192.168.10.100");
        byte[][] frames = {
                buildEthTcpFrame(client, 51000, server, 80, true, false, false, new byte[0]),
                buildEthTcpFrame(server, 80, client, 51000, false, true, false, "HTTP/1.1 200 OK".getBytes()),
                buildEthTcpFrame(client, 51000, server, 80, false, true, true, new byte[0])
        };

        for (int i = 0; i < frames.length; i++) {
            byte[] raw = frames[i];
            ByteBuffer rh = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
            rh.putInt(1700000000);
            rh.putInt(i * 15000);
            rh.putInt(raw.length);
            rh.putInt(raw.length);
            out.write(rh.array());
            out.write(raw);
        }
        return out.toByteArray();
    }

    private static byte[] buildEthTcpFrame(Inet4Address srcIp, int srcPort, Inet4Address dstIp, int dstPort,
                                           boolean syn, boolean ack, boolean rst, byte[] payload) {
        TcpPacket.Builder tcp = new TcpPacket.Builder()
                .srcPort(TcpPort.getInstance((short) srcPort))
                .dstPort(TcpPort.getInstance((short) dstPort))
                .sequenceNumber(1)
                .acknowledgmentNumber(1)
                .dataOffset((byte) 5)
                .syn(syn)
                .ack(ack)
                .rst(rst)
                .psh(payload.length > 0)
                .window((short) 29200)
                .srcAddr(srcIp)
                .dstAddr(dstIp)
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true);
        if (payload.length > 0) {
            tcp.payloadBuilder(new UnknownPacket.Builder().rawData(payload));
        }

        IpV4Packet.Builder ip = new IpV4Packet.Builder()
                .version(IpVersion.IPV4)
                .tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .ttl((byte) 64)
                .protocol(IpNumber.TCP)
                .srcAddr(srcIp)
                .dstAddr(dstIp)
                .payloadBuilder(tcp)
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true);

        EthernetPacket eth = new EthernetPacket.Builder()
                .srcAddr(MacAddress.getByName("aa:bb:cc:11:22:33"))
                .dstAddr(MacAddress.getByName("aa:bb:cc:44:55:66"))
                .type(EtherType.IPV4)
                .payloadBuilder(ip)
                .paddingAtBuild(true)
                .build();
        return eth.getRawData();
    }
}
