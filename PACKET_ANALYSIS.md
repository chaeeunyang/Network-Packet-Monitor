# Packet Analysis - CICIDS2017 데이터 분석

## 분석 목적

CICIDS2017 MachineLearningCSV 데이터를 분석하여 정상/공격 트래픽의 Label 분포, Feature 구조 및 데이터 품질을 확인함.

분석 결과는 Detection 단계의 머신러닝 학습 및 전처리에 활용할 수 있도록 정리함.

## 분석 내용

- 데이터 파일 및 Column 구조 확인
- 파일별 정상/공격 Label 분포 분석
- 전체 Label 분포 분석
- Feature별 특성 및 활용 가능성 분석
- NaN / Infinity 등 이상값 확인
- 중복 데이터 확인
- 상수 및 저분산 Feature 확인
- Class Imbalance 확인
- 머신러닝 적용 전 전처리 필요사항 정리

## 주요 확인사항

- Monday 데이터는 전체 BENIGN으로 확인됨
- 정상 데이터와 여러 공격 유형이 함께 존재함
- 일부 Feature에서 NaN 및 Infinity 확인됨
- 중복 데이터 및 중복 Column 확인됨
- 일부 공격 유형에서 Class Imbalance가 확인됨
- 일부 Feature는 머신러닝 적용 전 추가 검토가 필요함

## 분석 결과 파일

- `01_원본_데이터_파일_구조.xlsx` : 원본 파일 및 Column 구조
- `02_파일별_정상·공격_Label_분포.xlsx` : 파일별 정상/공격 Label 분포
- `03_전체_데이터_Label_분포.xlsx` : 전체 데이터 Label 분포
- `04_Feature_분석.xlsx` : Feature 분석 및 ML 활용 검토
- `05_중복데이터_품질문제.xlsx` : 데이터 품질 문제 및 검증 결과

## Detection 단계 전달사항

머신러닝 적용 전 다음 항목에 대한 검토가 필요함.

- NaN / Infinity 처리
- 중복 데이터 처리
- 상수 및 저분산 Feature 검토
- 중복 Column 처리
- Class Imbalance 고려
- 과적합 가능 Feature 검토

세부 수치 및 분석 결과는 각 Excel 파일에서 확인 가능함.

---

## 2026.10.10 추가 분석 — Feature 선별

### 분석 목적

Detection 담당자 피드백을 반영하여 정상/공격 구분에 크게 기여하지 않거나 데이터 패턴이 유사한 Feature를 선별함.

기존 `04_Feature_분석.xlsx`의 분석 결과를 보완하고, 머신러닝 적용 전 Feature별 활용 여부를 검토함.

### 분석 방법

- BENIGN과 Attack 데이터의 Feature별 통계 및 분포 비교
- 평균, 중앙값, 표준편차 등 기초 통계 분석
- KS 통계량, Effect Size, Mutual Information, AUC 등을 활용한 구분력 평가
- 상수·저분산·중복 Feature 확인
- 데이터 누수 및 과적합 가능성 검토

### Feature 선별 결과

| 분류 | 개수 | 내용 |
|---|---:|---|
| 유지 후보 | 37개 | 정상/공격 구분에 활용 가능한 Feature |
| 제외 후보 | 16개 | 상수·저분산·중복 등으로 활용도가 낮은 Feature |
| 추가 검토 | 25개 | 구분력, 중복성 또는 데이터 품질에 대한 추가 검증 필요 |
| ML 입력 제외 | 2개 | Label 및 source_file |

### 주요 확인사항

- 상수 Feature 및 다른 Feature와 중복되는 항목을 제외 후보로 분류함
- 정상/공격 구분력이 낮은 Feature를 통계적으로 검토함
- 판단이 불명확한 Feature는 임의로 제외하지 않고 추가 검토 대상으로 분류함
- 원본 데이터 및 기존 Feature 분석 결과는 유지함

### Detection 단계 전달사항

- 제외 후보 16개에 대한 제거 전후 모델 성능 비교 필요
- 추가 검토 25개는 실제 모델 적용 결과를 바탕으로 최종 판단 필요
- 최종 Feature 선택은 Detection 단계에서 결정 예정

### 추가 결과 파일

`06_Feature_선별_분석.xlsx`

Feature별 구분력 평가, 선별 결과 및 분류 근거를 정리함.
