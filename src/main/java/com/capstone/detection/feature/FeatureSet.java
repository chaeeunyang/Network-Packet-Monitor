package com.capstone.detection.feature;

/**
 * 학습에 사용할 Feature 묶음.
 */
public enum FeatureSet {
    /** 중복 컬럼(Fwd Header Length.1)만 제외한 전체 Feature */
    ALL,
    /** Packet Analysis 단계의 "제외 후보" 16개를 제거한 Feature */
    SELECTED
}
