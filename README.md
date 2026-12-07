# Detection UI1 (오탐 보정 + 실제 CICIDS2017 본 학습 내장 버전)

기존 `detection` 및 `detection_ui` 폴더는 그대로 보존하고, `ui1` 복사본에 **실제 CICIDS2017 전체 데이터셋(8개 파일, 283만 행) 본 학습 모델**과 **실시간·로컬(루프백/Wi-Fi) 정상 트래픽 오탐 보정 로직**을 적용한 버전입니다.

---

## 1. 빠른 실행 방법

```powershell
cd ui1
.\gradlew.bat bootRun --console=plain
```

서버가 켜지면 브라우저에서 접속하세요:
- **웹 대시보드 주소**: http://127.0.0.1:8080

---

## 2. `ui1` 주요 개선 사항 (정상·로컬 트래픽 오탐 해결)

1. **실제 CICIDS2017 전체 데이터셋 본 학습 모델 내장 (`models/detection-model.ser`)**
   - 기존 4,000행 합성 데모 모델(`demo-rf-*`) 대신 실제 CICIDS2017 8개 원본 CSV(전처리 후 고유 102만 행)로 학습한 **Random Forest 본 모델(`rf-all-*`, 정확도 99.76%, ROC-AUC 0.9999, 오탐률 0.10%)** 탑재
   - 언더샘플링 시 정상(`BENIGN`) 표본 사전확률(Prior)이 역전되지 않도록 보정
2. **실시간 패킷 → Flow 변환(`FlowAssembler` / `PcapPacketParser`) CICFlowMeter 규격 일치**
   - UDP 및 단방향 Flow의 미관측 `Init_Win_bytes`를 `0`(Nmap PortScan의 RST 윈도우 값) 대신 CICIDS2017 표준값 `-1`로 유지
   - TCP 플래그(`FIN/SYN/RST/PSH/ACK/URG` 등)를 누적 합계가 아닌 CICFlowMeter v3 규격(`0`/`1` 이진 존재 여부)으로 일치
   - 중간 합류(mid-stream) 연결의 서버→클라이언트 방향 역전 자동 보정, TCP 종료(FIN/RST) 직후 잔여 ACK 흡수 및 무의미한 Keep-Alive 0바이트 고아 단편 필터링
3. **로컬·루프백(`127.0.0.1`) 및 일상 트래픽 이상 탐지 오탐 제거**
   - `SniffingRuleDetector`: 웹 서버의 정상 응답 패킷(포트 443/8080 → 다수 클라이언트 임시 포트 ACK) 및 mDNS/SSDP 멀티캐스트가 `PORT_SCAN_SUSPECT` / `HOST_SWEEP_SUSPECT`로 오탐되던 문제 수정
   - `WindowAnomalyDetector`: 유휴 상태 후 일반 웹 서핑 수준의 트래픽 변동에서 `PPS_SPIKE` / `BPS_SPIKE` 및 `ISOLATION_FOREST`(`ML_ANOMALY`)가 상시 오탐되던 임계 기준 보정
   - `DetectionService`: 다중 클래스 불확실성 분산(최다 득표가 `BENIGN`인데 공격 클래스 합산 확률만 0.5를 넘는 현상) 방지 및 로컬 루프백·OS 멀티캐스트·단일 일반 웹/DNS 세션 도메인 보정
  
   - 지속적으로 수정 중
