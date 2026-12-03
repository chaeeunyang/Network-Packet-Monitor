package com.capstone.detection.monitor;

import com.capstone.detection.config.DetectionProperties;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Repository;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 로컬 패킷 수집 통계(traffic_stats)와 이상 탐지 이벤트(anomalies)를 SQLite 에 저장한다.
 */
@Repository
public class MonitorDatabase {

    private static final Logger log = LoggerFactory.getLogger(MonitorDatabase.class);

    private final Path dbPath;
    private final String jdbcUrl;

    public MonitorDatabase(DetectionProperties properties) {
        this.dbPath = Path.of(properties.getDbPath());
        this.jdbcUrl = "jdbc:sqlite:" + dbPath.toAbsolutePath();
    }

    @PostConstruct
    public synchronized void initDb() {
        try {
            if (dbPath.getParent() != null) {
                Files.createDirectories(dbPath.getParent());
            }
            try (Connection conn = open(); Statement st = conn.createStatement()) {
                st.execute("PRAGMA journal_mode=WAL;");
                st.execute("""
                        CREATE TABLE IF NOT EXISTS traffic_stats (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            timestamp TEXT NOT NULL,
                            packet_count INTEGER,
                            byte_count INTEGER,
                            pps REAL,
                            bps REAL,
                            tcp_count INTEGER,
                            udp_count INTEGER,
                            icmp_count INTEGER,
                            arp_count INTEGER DEFAULT 0,
                            other_count INTEGER,
                            active_flows INTEGER DEFAULT 0,
                            completed_flows INTEGER DEFAULT 0
                        )
                        """);
                st.execute("""
                        CREATE TABLE IF NOT EXISTS anomalies (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            timestamp TEXT NOT NULL,
                            anomaly_type TEXT,
                            severity TEXT,
                            description TEXT,
                            source TEXT,
                            src_ip TEXT,
                            dst_ip TEXT,
                            dst_port INTEGER,
                            confidence REAL
                        )
                        """);
                ensureColumn(conn, "traffic_stats", "arp_count", "INTEGER DEFAULT 0");
                ensureColumn(conn, "traffic_stats", "active_flows", "INTEGER DEFAULT 0");
                ensureColumn(conn, "traffic_stats", "completed_flows", "INTEGER DEFAULT 0");
                ensureColumn(conn, "anomalies", "src_ip", "TEXT");
                ensureColumn(conn, "anomalies", "dst_ip", "TEXT");
                ensureColumn(conn, "anomalies", "dst_port", "INTEGER");
                ensureColumn(conn, "anomalies", "confidence", "REAL");
            }
            log.info("SQLite 모니터링 DB 준비 완료: {}", dbPath.toAbsolutePath());
        } catch (Exception e) {
            throw new IllegalStateException("SQLite DB 초기화 실패: " + dbPath, e);
        }
    }

    public synchronized void saveTraffic(TrafficWindowStats data) {
        String sql = """
                INSERT INTO traffic_stats (
                    timestamp, packet_count, byte_count, pps, bps,
                    tcp_count, udp_count, icmp_count, arp_count, other_count,
                    active_flows, completed_flows
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """;
        try (Connection conn = open(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, data.timestamp());
            ps.setLong(2, data.packetCount());
            ps.setLong(3, data.byteCount());
            ps.setDouble(4, data.pps());
            ps.setDouble(5, data.bps());
            ps.setLong(6, data.tcpCount());
            ps.setLong(7, data.udpCount());
            ps.setLong(8, data.icmpCount());
            ps.setLong(9, data.arpCount());
            ps.setLong(10, data.otherCount());
            ps.setInt(11, data.activeFlows());
            ps.setInt(12, data.completedFlows());
            ps.executeUpdate();
        } catch (SQLException e) {
            log.error("traffic_stats 저장 실패: {}", e.getMessage());
        }
    }

    public synchronized void saveAnomaly(AnomalyEvent event) {
        String sql = """
                INSERT INTO anomalies (
                    timestamp, anomaly_type, severity, description, source,
                    src_ip, dst_ip, dst_port, confidence
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """;
        try (Connection conn = open(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, event.timestamp());
            ps.setString(2, event.anomalyType());
            ps.setString(3, event.severity());
            ps.setString(4, event.description());
            ps.setString(5, event.source());
            ps.setString(6, event.srcIp());
            ps.setString(7, event.dstIp());
            if (event.dstPort() != null) ps.setInt(8, event.dstPort());
            else ps.setNull(8, Types.INTEGER);
            if (event.confidence() != null) ps.setDouble(9, event.confidence());
            else ps.setNull(9, Types.REAL);
            ps.executeUpdate();
        } catch (SQLException e) {
            log.error("anomalies 저장 실패: {}", e.getMessage());
        }
    }

    /**
     * 시계열 차트 표시를 위해 최신 N건을 시간 오름차순으로 반환한다.
     */
    public synchronized List<TrafficWindowStats> getRecentTraffic(int limit) {
        int safeLimit = Math.clamp(limit, 1, 2000);
        String sql = "SELECT * FROM traffic_stats ORDER BY id DESC LIMIT ?";
        List<TrafficWindowStats> rows = new ArrayList<>();
        try (Connection conn = open(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, safeLimit);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    rows.add(new TrafficWindowStats(
                            rs.getLong("id"),
                            rs.getString("timestamp"),
                            rs.getLong("packet_count"),
                            rs.getLong("byte_count"),
                            rs.getDouble("pps"),
                            rs.getDouble("bps"),
                            rs.getLong("tcp_count"),
                            rs.getLong("udp_count"),
                            rs.getLong("icmp_count"),
                            rs.getLong("arp_count"),
                            rs.getLong("other_count"),
                            rs.getInt("active_flows"),
                            rs.getInt("completed_flows")));
                }
            }
        } catch (SQLException e) {
            log.error("traffic_stats 조회 실패: {}", e.getMessage());
        }
        Collections.reverse(rows);
        return rows;
    }

    /**
     * 최신 이상 탐지 이벤트를 최신순(내림차순)으로 반환한다.
     */
    public synchronized List<AnomalyEvent> getRecentAnomalies(int limit, String sourceFilter) {
        int safeLimit = Math.clamp(limit, 1, 2000);
        boolean filter = sourceFilter != null && !sourceFilter.isBlank();
        String sql = filter
                ? "SELECT * FROM anomalies WHERE UPPER(source) = UPPER(?) ORDER BY id DESC LIMIT ?"
                : "SELECT * FROM anomalies ORDER BY id DESC LIMIT ?";
        List<AnomalyEvent> rows = new ArrayList<>();
        try (Connection conn = open(); PreparedStatement ps = conn.prepareStatement(sql)) {
            if (filter) {
                ps.setString(1, sourceFilter.strip());
                ps.setInt(2, safeLimit);
            } else {
                ps.setInt(1, safeLimit);
            }
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    int portVal = rs.getInt("dst_port");
                    Integer dstPort = rs.wasNull() ? null : portVal;
                    double confVal = rs.getDouble("confidence");
                    Double conf = rs.wasNull() ? null : confVal;
                    rows.add(new AnomalyEvent(
                            rs.getLong("id"),
                            rs.getString("timestamp"),
                            rs.getString("anomaly_type"),
                            rs.getString("severity"),
                            rs.getString("description"),
                            rs.getString("source"),
                            rs.getString("src_ip"),
                            rs.getString("dst_ip"),
                            dstPort,
                            conf));
                }
            }
        } catch (SQLException e) {
            log.error("anomalies 조회 실패: {}", e.getMessage());
        }
        return rows;
    }

    public synchronized long countAnomalies() {
        try (Connection conn = open();
             Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery("SELECT COUNT(*) FROM anomalies")) {
            return rs.next() ? rs.getLong(1) : 0L;
        } catch (SQLException e) {
            return 0L;
        }
    }

    public synchronized void clearAll() {
        try (Connection conn = open(); Statement st = conn.createStatement()) {
            st.executeUpdate("DELETE FROM traffic_stats");
            st.executeUpdate("DELETE FROM anomalies");
        } catch (SQLException e) {
            log.error("DB 초기화 실패: {}", e.getMessage());
        }
    }

    private Connection open() throws SQLException {
        Connection c = DriverManager.getConnection(jdbcUrl);
        try (Statement st = c.createStatement()) {
            st.execute("PRAGMA busy_timeout=5000;");
        }
        return c;
    }

    private static void ensureColumn(Connection conn, String table, String column, String typeDef) {
        try (Statement st = conn.createStatement()) {
            st.execute("ALTER TABLE " + table + " ADD COLUMN " + column + " " + typeDef);
        } catch (SQLException ignored) {
            // 이미 존재하는 컬럼이면 무시
        }
    }
}
