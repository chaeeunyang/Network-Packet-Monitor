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

        // 1. 로컬 인터페이스 목록 조회 (/interfaces 호환)
        mvc.perform(get("/interfaces"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.interfaces").isArray());

        // 2. 시뮬레이션 인터페이스(sim0) 수집 시작 -> 대기 -> 중지 -> SQLite /stats 및 /anomalies 확인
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
    void sniffingRuleAndWindowStatisticalDetectorsCatchThreats() {
        // 1. ARP 스푸핑 + 포트 스캔 탐지 검증
        SniffingRuleDetector sniffing = new SniffingRuleDetector(10, 30);
        sniffing.observe(new ParsedPacket(1_000, "ARP", 0, 60, 0, 28,
                "192.168.1.1", 0, "192.168.1.10", 0,
                false, false, false, false, false, false, false, false, -1,
                true, "192.168.1.1", "aa:bb:cc:00:00:01", "192.168.1.10"));
        sniffing.observe(new ParsedPacket(2_000, "ARP", 0, 60, 0, 28,
                "192.168.1.1", 0, "192.168.1.10", 0,
                false, false, false, false, false, false, false, false, -1,
                true, "192.168.1.1", "de:ad:be:ef:11:22", "192.168.1.10"));

        for (int port = 1; port <= 15; port++) {
            sniffing.observe(new ParsedPacket(3_000 + port, "TCP", 6, 60, 0, 20,
                    "203.0.113.9", 40000 + port, "192.168.1.10", port,
                    false, true, false, false, false, false, false, false, 1024,
                    false, null, null, null));
        }

        List<AnomalyEvent> ruleAlerts = sniffing.flushWindow("2026-12-03T00:00:00Z");
        assertThat(ruleAlerts).extracting(AnomalyEvent::anomalyType)
                .contains("ARP_SPOOFING_SUSPECT", "PORT_SCAN_SUSPECT");

        // 2. Z-Score PPS 급증 및 IsolationForest 이상치 탐지 검증
        WindowAnomalyDetector winDetector = new WindowAnomalyDetector(5, 3.0);
        for (int i = 0; i < 32; i++) {
            double pps = 20.0 + (i % 3);
            winDetector.analyze(new TrafficWindowStats(
                    null, "2026-12-03T00:00:00Z", 200, 12000, pps, pps * 500, 180, 20, 0, 0, 0, 5, 5));
        }
        List<AnomalyEvent> spikeAlerts = winDetector.analyze(new TrafficWindowStats(
                null, "2026-12-03T00:01:00Z", 5000, 400000, 500.0, 320000.0, 4900, 100, 0, 0, 0, 50, 40));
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
    void flowAssemblerComputesBidirectionalFeatures() {
        FlowAssembler assembler = new FlowAssembler(15, 60);
        assertThat(assembler.accept(new ParsedPacket(1_000_000L, "TCP", 6, 74, 20, 20,
                "192.168.0.5", 50123, "93.184.216.34", 80,
                false, true, false, false, false, false, false, false, 29200,
                false, null, null, null))).isNull();
        assertThat(assembler.accept(new ParsedPacket(1_050_000L, "TCP", 6, 560, 500, 20,
                "93.184.216.34", 80, "192.168.0.5", 50123,
                false, false, false, true, true, false, false, false, 28960,
                false, null, null, null))).isNull();
        Map<String, Object> done = assembler.accept(new ParsedPacket(1_100_000L, "TCP", 6, 54, 0, 20,
                "192.168.0.5", 50123, "93.184.216.34", 80,
                false, false, true, false, true, false, false, false, 29200,
                false, null, null, null));

        assertThat(done).isNotNull();
        assertThat(done.get("Total Fwd Packets")).isEqualTo(2.0);
        assertThat(done.get("Total Backward Packets")).isEqualTo(1.0);
        assertThat(done.get("Flow Duration")).isEqualTo(100_000.0);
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

    private static byte[] buildMinimalTcpPcap() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        // Global Header (24 bytes, little-endian magic 0xd4c3b2a1 -> write 0xa1b2c3d4 in LE)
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
