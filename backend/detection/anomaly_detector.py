
from collections import deque

import numpy as np
from sklearn.ensemble import IsolationForest

from backend.config import (
    MIN_BASELINE_SAMPLES,
    Z_SCORE_THRESHOLD,
    ML_MIN_SAMPLES,
    ML_CONTAMINATION
)


class AnomalyDetector:

    def __init__(self):

        self.history = deque(maxlen=300)

        self.model = IsolationForest(
            n_estimators=100,
            contamination=ML_CONTAMINATION,
            random_state=42
        )

    def analyze(self, stats):

        features = [
            stats["pps"],
            stats["bps"],
            stats["tcp_count"],
            stats["udp_count"],
            stats["icmp_count"],
            stats["other_count"]
        ]

        results = []

        # 통계 기반 탐지
        if len(self.history) >= MIN_BASELINE_SAMPLES:

            previous = np.array(self.history)

            for index, name in [
                (0, "PPS"),
                (1, "BPS")
            ]:

                values = previous[:, index]

                mean = np.mean(values)
                std = np.std(values)

                if std > 0:
                    z_score = (
                        features[index] - mean
                    ) / std

                    if z_score > Z_SCORE_THRESHOLD:
                        results.append({
                            "anomaly_type": f"{name}_SPIKE",
                            "severity": "HIGH",
                            "description": (
                                f"{name} 급증: "
                                f"현재값={features[index]:.2f}, "
                                f"평균={mean:.2f}"
                            ),
                            "source": "STATISTICAL"
                        })

        # 머신러닝 기반 탐지
        if len(self.history) >= ML_MIN_SAMPLES:

            training_data = np.array(self.history)

            self.model.fit(training_data)

            prediction = self.model.predict(
                np.array([features])
            )[0]

            if prediction == -1:
                results.append({
                    "anomaly_type": "ML_ANOMALY",
                    "severity": "MEDIUM",
                    "description": (
                        "Isolation Forest가 "
                        "비정상 트래픽 패턴으로 분류"
                    ),
                    "source": "ISOLATION_FOREST"
                })

        # 현재 데이터를 다음 분석을 위한 이력에 추가
        self.history.append(features)

        return results
