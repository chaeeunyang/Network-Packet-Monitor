# Detection ↔ Dashboard 연동 REST API 명세서

- **기본 주소(Base URL)**: `http://127.0.0.1:8000` (`PORT` 환경변수로 변경 가능)
- **CORS**: 모든 경로(`/**`) 및 모든 Origin(`*`) 허용
- **기존 팀 레포(`Network-Packet-Monitor`) 완벽 호환**: 기존 대시보드가 호출하던 `/interfaces`, `/capture/start`, `/capture/stop`, `/status`, `/stats`, `/anomalies` 가 동일한 JSON 구조로 동작하며, 확장 대시보드용 `/api/v1/...` 엔드포인트도 함께 제공합니다.

---

## 1. 실시간 패킷 수집 및 모니터링 API (기존 대시보드 호환 + 확장)

| 메서드 | 경로 (v1 별칭) | 설명 |
|---|---|---|
| `GET` | `/interfaces` (`/api/v1/interfaces`) | 로컬 네트워크 어댑터 목록 (`Wi-Fi`, `Ethernet`, `Loopback`, `Simulation(sim0)`) |
| `POST` | `/capture/start` (`/api/v1/capture/start`) | 선택한 어댑터에서 실시간 패킷 수집 시작 (`{"interface": "..."}`) |
| `POST` | `/capture/stop` (`/api/v1/capture/stop`) | 실시간 패킷 수집 중지 및 잔여 Flow 분석 마감 |
| `GET` | `/status` (`/api/v1/capture/status`) | 수집 실행 여부, 누적 패킷 수, 조립된 Flow 수, 누적 이상 탐지 건수 |
| `GET` | `/stats` (`/api/v1/stats?limit=100`) | 10초 윈도우 단위 실시간 트래픽 통계 (`pps`, `bps`, `tcp_count`, `udp_count`, `icmp_count`, `arp_count`) |
| `GET` | `/anomalies` (`/api/v1/anomalies?limit=100&source=...`) | 통합 이상 탐지 이벤트 (`STATISTICAL`, `ISOLATION_FOREST`, `SNIFFING_RULE`, `CICIDS_RF_FLOW`) |

### `/anomalies` 에서 반환되는 탐지 출처(`source`) 및 유형(`anomaly_type`)
| `source` | `anomaly_type` 예시 | 탐지 원리 |
|---|---|---|
| `STATISTICAL` | `PPS_SPIKE`, `BPS_SPIKE` | 최근 윈도우 평균 대비 Z-Score(`> 3.0`) 급증 탐지 |
| `ISOLATION_FOREST` | `ML_ANOMALY` | Smile `IsolationForest` 비지도 다변량 볼륨 이상치 탐지 |
| `SNIFFING_RULE` | `ARP_SPOOFING_SUSPECT`, `ARP_FLOOD_SUSPECT`, `PORT_SCAN_SUSPECT`, `SYN_FLOOD_SUSPECT`, `HOST_SWEEP_SUSPECT` | 패킷 스니핑(MITM ARP 변조) 및 사전 정찰 징후 규칙 탐지 |
| `CICIDS_RF_FLOW` | `FLOW_DDOS`, `FLOW_DOS`, `FLOW_PORTSCAN`, `FLOW_BRUTEFORCE`, `FLOW_WEBATTACK`, `FLOW_BOT` | 조립된 양방향 Flow 의 78개 Feature 를 CICIDS2017 학습 RandomForest 모델로 분류 |

---

## 2. 파일 분석 및 상세 침입 탐지 API (`/api/v1/...`)

| 메서드 | 경로 | 설명 |
|---|---|---|
| `GET` | `/api/v1/dashboard/overview` | **대시보드 올인원 API**: 수집 상태 + 모델 성능 요약 + 정상/공격 비율 + 공격 유형/심각도 분포 + 최근 윈도우 트래픽 + 최근 이상 징후 + 상위 공격 IP/포트 |
| `POST` | `/api/v1/detect/pcap` | **PCAP 파일(`.pcap`) 업로드** → 패킷 파싱 + 스니핑 규칙 검사 + 양방향 Flow 조립 + CICIDS2017 ML 분류 일괄 수행 |
| `POST` | `/api/v1/detect/csv` | **CICFlowMeter / CICIDS2017 CSV 업로드** → 컬럼 자동 매핑 + CICIDS2017 ML 분류 |
| `POST` | `/api/v1/detect/flows` | Flow 특징값 JSON 배열 직접 전송 및 실시간 분류 |
| `POST` | `/api/v1/compat/check` | CSV 파일의 Feature 호환성 사전 점검 |
| `GET` | `/api/v1/results` | 개별 Flow 예측 결과 필터링·페이지 조회 (`onlyAttack`, `label`, `severity`, `srcIp`, `dstIp`, `page`, `size`) |
| `GET` | `/api/v1/model` | 로드된 RandomForest 모델 상세 정보 및 Accuracy / Precision / Recall / F1 / ROC-AUC |
| `POST` | `/api/v1/model/reload` | 재학습된 모델 무중단 리로드 |
| `GET` | `/api/v1/batches/{batchId}/csv` | 배치 탐지 결과 CSV 다운로드 |
| `POST` | `/api/v1/results/clear` | 메모리 및 SQLite 모니터링 이력 전체 초기화 (시연 리셋용) |

---

## 3. 호출 예시

### 3.1 실시간 패킷 수집 시작
```bash
curl -X POST "http://127.0.0.1:8000/capture/start" \
  -H "Content-Type: application/json" \
  -d '{"interface": "sim0", "promiscuous": true}'
```

### 3.2 PCAP 파일 업로드 분석 (`POST /api/v1/detect/pcap`)
```bash
curl -X POST "http://127.0.0.1:8000/api/v1/detect/pcap" \
  -F "file=@capture_sample.pcap"
```

### 3.3 CICFlowMeter CSV 파일 업로드 분석 (`POST /api/v1/detect/csv`)
```bash
curl -X POST "http://127.0.0.1:8000/api/v1/detect/csv?returnLimit=100" \
  -F "file=@sample-data/sample_cicflowmeter_capture.csv"
```
