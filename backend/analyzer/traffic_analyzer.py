
from datetime import datetime, timezone


class TrafficAnalyzer:

    def __init__(self):
        self.reset()

    def reset(self):
        self.packet_count = 0
        self.byte_count = 0

        self.tcp_count = 0
        self.udp_count = 0
        self.icmp_count = 0
        self.other_count = 0

    def add_packet(self, packet_size, protocol):

        self.packet_count += 1
        self.byte_count += packet_size

        if protocol == "TCP":
            self.tcp_count += 1

        elif protocol == "UDP":
            self.udp_count += 1

        elif protocol == "ICMP":
            self.icmp_count += 1

        else:
            self.other_count += 1

    def get_stats(self, elapsed):

        elapsed = max(elapsed, 0.001)

        result = {
            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(),

            "packet_count": self.packet_count,
            "byte_count": self.byte_count,

            "pps": round(
                self.packet_count / elapsed, 2
            ),

            "bps": round(
                self.byte_count * 8 / elapsed, 2
            ),

            "tcp_count": self.tcp_count,
            "udp_count": self.udp_count,
            "icmp_count": self.icmp_count,
            "other_count": self.other_count
        }

        self.reset()

        return result
