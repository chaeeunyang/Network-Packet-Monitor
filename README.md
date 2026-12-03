# Detection UI (웹 관제 대시보드 내장 버전 — Spring Boot)

기존 `detection`(순수 백엔드 버전)은 그대로 유지하고, 복사본에 **풀스택 통합 관제 웹 대시보드(`index.html`, `styles.css`, `app.js`)**를 내장한 버전입니다.

---

## 1. 빠른 실행 방법

기존 `detection`(8000번 포트)과 동시에 켜도 충돌하지 않도록 기본 포트를 **`8080`**으로 설정해 두었습니다.

```powershell
cd detection_ui
.\gradlew.bat bootRun --console=plain
```

서버가 켜지면 브라우저에서 바로 접속하세요:
- **웹 대시보드 주소**: http://127.0.0.1:8080

Java의 경우 21버전으로 다운받길 바랍니다.

---

## 2. 웹 대시보드에서 바로 할 수 있는 기능

1. **실시간 로컬 패킷 수집 (`📡 실시간 로컬 패킷 수집` 패널)**
   - `시뮬레이터(시연용, sim0)` 또는 실제 `Wi-Fi / Ethernet / 로컬 루프백` 어댑터를 고르고 **`▶ 실시간 수집 시작`** 클릭
   - 2초 자동 갱신으로 실시간 **초당 패킷(PPS) · 전송률(Kbps) 라인 차트**, **프로토콜 점유율**, **스니핑 규칙 알림(ARP 변조, 포트 스캔)** 이 실시간으로 올라옵니다.
2. **파일 분석 & 공격 시뮬레이션 주입 (`📂 파일 분석 · 공격 테스트 주입` 패널)**
   - **Flow CSV 분석**: `sample-data/sample_cicflowmeter_capture.csv` 또는 실제 CICFlowMeter CSV 업로드 + 호환성 사전 점검
   - **PCAP 분석**: Wireshark 등으로 캡처한 `.pcap` 파일 업로드 → Flow 자동 조립 + 스니핑 규칙 검사 + ML 분류
   - **즉시 공격 트래픽 테스트**: 클릭 한 번으로 `DDoS`, `PortScan`, `DoS Hulk`, `BruteForce`, `BENIGN` Flow 데이터를 주입해 실시간 판별 확인
3. **상세 조회 & CSV 다운로드 (하단 3개 탭)**
   - **통합 스니핑 · 이상 탐지 기록**: 탐지 엔진별(`SNIFFING_RULE`, `CICIDS_RF_FLOW`, `STATISTICAL`, `ISOLATION_FOREST`) 필터링
   - **개별 Flow ML 판별 상세**: 공격/정상, 공격 유형, 심각도, 출발지/목적지 IP 검색 + **행 클릭 시 클래스별 예측 확률 팝업**
   - **모델 평가 지표 & 배치 다운로드**: Accuracy, Macro F1, 탐지율(Recall), 오탐률(FPR) 확인 및 배치별 결과 **CSV 원클릭 다운로드**
