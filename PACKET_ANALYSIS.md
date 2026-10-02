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
