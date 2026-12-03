# Detection 학습 결과 리포트

- 실행 ID: `20261202-233945`
- 알고리즘: Random Forest (Smile), 트리 80개, 최대 깊이 18
- 데이터: `sample-data\sample_cicids2017_train.csv` (1개 파일)
- 배포 모델: **SELECTED** (`demo-rf-selected-20261202-233945`)

## 1. 데이터 전처리

| 항목 | 행 수 |
|---|---:|
| 원본 전체 | 4,080 |
| 라벨 없음 제거 | 0 |
| NaN / Infinity 포함 행 제거 | 2 |
| 중복 행 제거 | 80 |
| **최종** | **3,998** |

### 라벨 분포 (그룹화 후)

| 라벨 | 전체 | 학습 | 평가 |
|---|---:|---:|---:|
| BENIGN | 2,169 | 1,735 | 434 |
| DoS | 805 | 644 | 161 |
| DDoS | 422 | 338 | 84 |
| PortScan | 275 | 220 | 55 |
| BruteForce | 164 | 131 | 33 |
| WebAttack | 93 | 74 | 19 |
| Bot | 70 | 56 | 14 |

> 학습 데이터는 클래스당 최대 50,000개로 제한(언더샘플링)했고, 평가 데이터는 원래 분포를 유지했습니다.

## 2. 실험별 성능 비교

| Feature 묶음 | 특징 수 | Accuracy | Macro Precision | Macro Recall | Macro F1 | 공격 탐지율 | 오탐률(FPR) | ROC-AUC | 학습 시간(초) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| ALL | 61 | 99.88% | 99.97% | 99.25% | 99.60% | 99.73% | 0.00% | 1.0000 | 0.1 |
| SELECTED | 57 | 99.88% | 99.97% | 99.25% | 99.60% | 99.73% | 0.00% | 1.0000 | 0.0 |

- ALL: 중복 컬럼(Fwd Header Length.1)만 제외한 전체 특징
- SELECTED: Packet Analysis 의 제외 후보 16개 제거 [Fwd Header Length.1, Subflow Fwd Packets, Subflow Bwd Packets, SYN Flag Count, ECE Flag Count, RST Flag Count, CWE Flag Count, Fwd URG Flags, Bwd PSH Flags, Bwd URG Flags, Fwd Avg Bytes/Bulk, Fwd Avg Packets/Bulk, Fwd Avg Bulk Rate, Bwd Avg Bytes/Bulk, Bwd Avg Packets/Bulk, Bwd Avg Bulk Rate]
- 학습 데이터에서 값이 하나뿐인 상수 특징은 자동으로 제거

## 3. 상세 결과: ALL

상수로 제거된 특징: [Bwd PSH Flags, Fwd URG Flags, Bwd URG Flags, ACK Flag Count, URG Flag Count, CWE Flag Count, ECE Flag Count, Fwd Avg Bytes/Bulk, Fwd Avg Packets/Bulk, Fwd Avg Bulk Rate, Bwd Avg Bytes/Bulk, Bwd Avg Packets/Bulk, Bwd Avg Bulk Rate, min_seg_size_forward, Active Std]

### 클래스별 지표

| 라벨 | Precision | Recall | F1 | 평가 표본 수 |
|---|---:|---:|---:|---:|
| BENIGN | 99.77% | 100.00% | 99.88% | 434 |
| DoS | 100.00% | 100.00% | 100.00% | 161 |
| DDoS | 100.00% | 100.00% | 100.00% | 84 |
| PortScan | 100.00% | 100.00% | 100.00% | 55 |
| BruteForce | 100.00% | 100.00% | 100.00% | 33 |
| WebAttack | 100.00% | 94.74% | 97.30% | 19 |
| Bot | 100.00% | 100.00% | 100.00% | 14 |

### 정상 vs 공격 (이진)

| 지표 | 값 |
|---|---:|
| Accuracy | 99.88% |
| Precision | 100.00% |
| Recall (탐지율) | 99.73% |
| F1-score | 99.86% |
| False Positive Rate (오탐률) | 0.00% |
| TP / FP / TN / FN | 365 / 0 / 434 / 1 |

### 혼동행렬 (행: 실제, 열: 예측)

| 실제 \ 예측 | BENIGN | DoS | DDoS | PortScan | BruteForce | WebAttack | Bot |
|---|---:|---:|---:|---:|---:|---:|---:|
| **BENIGN** | 434 | 0 | 0 | 0 | 0 | 0 | 0 |
| **DoS** | 0 | 161 | 0 | 0 | 0 | 0 | 0 |
| **DDoS** | 0 | 0 | 84 | 0 | 0 | 0 | 0 |
| **PortScan** | 0 | 0 | 0 | 55 | 0 | 0 | 0 |
| **BruteForce** | 0 | 0 | 0 | 0 | 33 | 0 | 0 |
| **WebAttack** | 1 | 0 | 0 | 0 | 0 | 18 | 0 |
| **Bot** | 0 | 0 | 0 | 0 | 0 | 0 | 14 |

### 특징 중요도 상위 15개

| 순위 | 특징 | 중요도 |
|---:|---|---:|
| 1 | Init_Win_bytes_backward | 4.25% |
| 2 | Init_Win_bytes_forward | 4.21% |
| 3 | Idle Min | 3.97% |
| 4 | Average Packet Size | 3.67% |
| 5 | Fwd Packet Length Std | 3.55% |
| 6 | Fwd IAT Max | 3.38% |
| 7 | Idle Mean | 3.04% |
| 8 | Flow IAT Max | 2.96% |
| 9 | Bwd Packet Length Min | 2.92% |
| 10 | Fwd IAT Min | 2.90% |
| 11 | Fwd Packet Length Min | 2.88% |
| 12 | Min Packet Length | 2.66% |
| 13 | Max Packet Length | 2.64% |
| 14 | Fwd IAT Total | 2.51% |
| 15 | Bwd Packet Length Max | 2.43% |

추론 속도: 약 207,275 flows/초

## 3. 상세 결과: SELECTED

상수로 제거된 특징: [ACK Flag Count, URG Flag Count, min_seg_size_forward, Active Std]

### 클래스별 지표

| 라벨 | Precision | Recall | F1 | 평가 표본 수 |
|---|---:|---:|---:|---:|
| BENIGN | 99.77% | 100.00% | 99.88% | 434 |
| DoS | 100.00% | 100.00% | 100.00% | 161 |
| DDoS | 100.00% | 100.00% | 100.00% | 84 |
| PortScan | 100.00% | 100.00% | 100.00% | 55 |
| BruteForce | 100.00% | 100.00% | 100.00% | 33 |
| WebAttack | 100.00% | 94.74% | 97.30% | 19 |
| Bot | 100.00% | 100.00% | 100.00% | 14 |

### 정상 vs 공격 (이진)

| 지표 | 값 |
|---|---:|
| Accuracy | 99.88% |
| Precision | 100.00% |
| Recall (탐지율) | 99.73% |
| F1-score | 99.86% |
| False Positive Rate (오탐률) | 0.00% |
| TP / FP / TN / FN | 365 / 0 / 434 / 1 |

### 혼동행렬 (행: 실제, 열: 예측)

| 실제 \ 예측 | BENIGN | DoS | DDoS | PortScan | BruteForce | WebAttack | Bot |
|---|---:|---:|---:|---:|---:|---:|---:|
| **BENIGN** | 434 | 0 | 0 | 0 | 0 | 0 | 0 |
| **DoS** | 0 | 161 | 0 | 0 | 0 | 0 | 0 |
| **DDoS** | 0 | 0 | 84 | 0 | 0 | 0 | 0 |
| **PortScan** | 0 | 0 | 0 | 55 | 0 | 0 | 0 |
| **BruteForce** | 0 | 0 | 0 | 0 | 33 | 0 | 0 |
| **WebAttack** | 1 | 0 | 0 | 0 | 0 | 18 | 0 |
| **Bot** | 0 | 0 | 0 | 0 | 0 | 0 | 14 |

### 특징 중요도 상위 15개

| 순위 | 특징 | 중요도 |
|---:|---|---:|
| 1 | Flow IAT Max | 4.09% |
| 2 | Min Packet Length | 3.77% |
| 3 | Init_Win_bytes_forward | 3.75% |
| 4 | Flow IAT Min | 3.59% |
| 5 | Init_Win_bytes_backward | 3.54% |
| 6 | Idle Mean | 3.37% |
| 7 | Max Packet Length | 3.21% |
| 8 | Packet Length Variance | 2.77% |
| 9 | Bwd Packet Length Min | 2.73% |
| 10 | Fwd IAT Max | 2.64% |
| 11 | Fwd IAT Std | 2.60% |
| 12 | Idle Max | 2.59% |
| 13 | Idle Std | 2.56% |
| 14 | Bwd Packet Length Std | 2.52% |
| 15 | Fwd Packet Length Min | 2.51% |

추론 속도: 약 938,967 flows/초
