
from backend.detection.anomaly_detector import AnomalyDetector


def make_stats(pps=10, bps=1000):

    return {
        "pps": pps,
        "bps": bps,
        "tcp_count": 10,
        "udp_count": 2,
        "icmp_count": 0,
        "other_count": 0
    }


def test_detector_initialization():

    detector = AnomalyDetector()

    assert len(detector.history) == 0


def test_detector_normal_traffic():

    detector = AnomalyDetector()

    for _ in range(15):
        detector.analyze(make_stats())

    result = detector.analyze(make_stats())

    assert isinstance(result, list)


def test_detector_history():

    detector = AnomalyDetector()

    detector.analyze(make_stats())

    assert len(detector.history) == 1
