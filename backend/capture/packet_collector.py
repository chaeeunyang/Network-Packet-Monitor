
import threading
import time
import re

from scapy.all import (
    sniff,
    get_if_list,
    IP,
    IPv6,
    TCP,
    UDP,
    ICMP
)

from backend.analyzer.traffic_analyzer import TrafficAnalyzer
from backend.detection.anomaly_detector import AnomalyDetector
from backend.database.db import save_traffic, save_anomaly
from backend.config import WINDOW_SECONDS


class PacketCollector:

    def __init__(self):

        self.running = False
        self.thread = None
        self.stop_event = threading.Event()

        self.interface = None
        self.capture_error = None

        self.analyzer = TrafficAnalyzer()
        self.detector = AnomalyDetector()

        self.total_packets = 0
        self.total_anomalies = 0

    @staticmethod
    def get_interfaces():
        names = get_if_list()
        descriptions = {}

        # Scapy's Windows helper provides friendly adapter descriptions while
        # get_if_list() provides the identifiers accepted by sniff().
        try:
            from scapy.arch.windows import get_windows_if_list

            for adapter in get_windows_if_list():
                name = adapter.get("name") or ""
                description = adapter.get("description") or adapter.get("netid") or name
                guid = (adapter.get("guid") or "").strip("{}")
                pcap_name = adapter.get("pcap_name")
                if guid:
                    pcap_name = pcap_name or rf"\Device\NPF_{{{guid}}}"
                for key in (pcap_name, name):
                    if key:
                        descriptions[key.casefold()] = description
        except Exception:
            pass

        interfaces = []
        for name in names:
            description = descriptions.get(name.casefold(), name)
            if name.casefold() in {r"\device\npf_loopback", "npcap loopback adapter"}:
                interfaces.append({
                    "name": name,
                    "description": "로컬 루프백 (localhost)",
                    "type": "Loopback",
                })
                continue

            normalized = re.sub(r"[^a-z0-9]", "", description.lower())
            if any(word in normalized for word in ("wifi", "wireless", "wlan", "80211")):
                kind = "Wi-Fi"
            elif any(word in normalized for word in ("ethernet", "gigabit", "gbe", "lan")):
                kind = "Ethernet"
            else:
                kind = "기타"

            interfaces.append({
                "name": name,
                "description": description,
                "type": kind,
            })

        return interfaces

    def start(self, interface):

        if self.running:
            return False

        if interface not in {item["name"] for item in self.get_interfaces()}:
            raise ValueError("Invalid network interface")

        self.interface = interface
        self.capture_error = None
        self.stop_event.clear()
        self.running = True

        self.thread = threading.Thread(
            target=self._capture_loop,
            daemon=True
        )

        self.thread.start()

        return True

    def stop(self):

        self.stop_event.set()

        if self.thread:
            self.thread.join(timeout=3)

        self.running = False

    def _process_packet(self, packet):

        if not (IP in packet or IPv6 in packet):
            return

        if TCP in packet:
            protocol = "TCP"

        elif UDP in packet:
            protocol = "UDP"

        elif ICMP in packet:
            protocol = "ICMP"

        else:
            protocol = "OTHER"

        self.analyzer.add_packet(
            packet_size=len(packet),
            protocol=protocol
        )

        self.total_packets += 1

    def _capture_loop(self):

        last_flush = time.monotonic()

        try:
            while not self.stop_event.is_set():

                sniff(
                    iface=self.interface,
                    filter="ip or ip6",
                    prn=self._process_packet,
                    store=False,
                    timeout=1
                )

                now = time.monotonic()
                elapsed = now - last_flush

                if elapsed >= WINDOW_SECONDS:

                    stats = self.analyzer.get_stats(
                        elapsed
                    )

                    save_traffic(stats)

                    anomalies = self.detector.analyze(
                        stats
                    )

                    for anomaly in anomalies:

                        anomaly["timestamp"] = (
                            stats["timestamp"]
                        )

                        save_anomaly(anomaly)

                        self.total_anomalies += 1

                    last_flush = now

        except Exception as error:
            self.capture_error = str(error)
            print(f"Capture error: {error}")

        finally:
            self.running = False
