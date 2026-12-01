
import sqlite3

from backend.config import DB_PATH


def get_connection():
    conn = sqlite3.connect(
        str(DB_PATH),
        timeout=10
    )
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_connection() as conn:

        conn.execute("""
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
                other_count INTEGER
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS anomalies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                anomaly_type TEXT,
                severity TEXT,
                description TEXT,
                source TEXT
            )
        """)

        conn.commit()


def save_traffic(data):
    with get_connection() as conn:
        conn.execute("""
            INSERT INTO traffic_stats (
                timestamp,
                packet_count,
                byte_count,
                pps,
                bps,
                tcp_count,
                udp_count,
                icmp_count,
                other_count
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            data["timestamp"],
            data["packet_count"],
            data["byte_count"],
            data["pps"],
            data["bps"],
            data["tcp_count"],
            data["udp_count"],
            data["icmp_count"],
            data["other_count"]
        ))
        conn.commit()


def save_anomaly(data):
    with get_connection() as conn:
        conn.execute("""
            INSERT INTO anomalies (
                timestamp,
                anomaly_type,
                severity,
                description,
                source
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            data["timestamp"],
            data["anomaly_type"],
            data["severity"],
            data["description"],
            data["source"]
        ))
        conn.commit()


def get_recent_traffic(limit=100):
    with get_connection() as conn:
        rows = conn.execute("""
            SELECT * FROM traffic_stats
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        return [dict(row) for row in reversed(rows)]


def get_recent_anomalies(limit=100):
    with get_connection() as conn:
        rows = conn.execute("""
            SELECT * FROM anomalies
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        return [dict(row) for row in rows]
