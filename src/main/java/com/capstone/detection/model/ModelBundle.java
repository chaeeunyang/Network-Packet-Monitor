package com.capstone.detection.model;

import com.capstone.detection.feature.FeatureSet;
import com.capstone.detection.feature.LabelMapper;
import smile.classification.RandomForest;
import smile.data.Tuple;
import smile.data.type.StructType;

import java.io.Serial;
import java.io.Serializable;
import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * 학습된 모델과 추론에 필요한 정보(특징 순서, 라벨, 결측 대체값)를 한 파일로 묶은 객체.
 * 학습 시 그대로 직렬화하여 저장하고, 서버 시작 시 읽어 들인다.
 */
public class ModelBundle implements Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    private final String version;
    private final Instant trainedAt;
    private final String algorithm;
    private final FeatureSet featureSet;
    private final List<String> featureNames;
    private final List<String> classNames;
    /** 특징별 학습 데이터 중앙값: 추론 시 결측/Inf 값 대체용 */
    private final double[] medians;
    private final Map<String, String> params;
    private final RandomForest model;

    private transient volatile StructType schema;
    private transient volatile int benignIndex = -2;

    public ModelBundle(String version, Instant trainedAt, String algorithm, FeatureSet featureSet,
                       List<String> featureNames, List<String> classNames, double[] medians,
                       Map<String, String> params, RandomForest model) {
        this.version = version;
        this.trainedAt = trainedAt;
        this.algorithm = algorithm;
        this.featureSet = featureSet;
        this.featureNames = List.copyOf(featureNames);
        this.classNames = List.copyOf(classNames);
        this.medians = medians.clone();
        this.params = Map.copyOf(params);
        this.model = model;
    }

    /**
     * 한 Flow 에 대한 클래스별 확률.
     *
     * @param features featureNames 순서의 특징 값
     * @return classNames 순서의 확률
     */
    public double[] predictProba(double[] features) {
        if (schema == null) {
            schema = model.schema();
        }
        double[] proba = new double[classNames.size()];
        model.predict(Tuple.of(features, schema), proba);
        return proba;
    }

    /** BENIGN 클래스 인덱스 (없으면 -1) */
    public int benignIndex() {
        if (benignIndex == -2) {
            benignIndex = classNames.indexOf(LabelMapper.BENIGN);
        }
        return benignIndex;
    }

    public String version() { return version; }
    public Instant trainedAt() { return trainedAt; }
    public String algorithm() { return algorithm; }
    public FeatureSet featureSet() { return featureSet; }
    public List<String> featureNames() { return featureNames; }
    public List<String> classNames() { return classNames; }
    public double[] medians() { return medians.clone(); }
    public double median(int featureIndex) { return medians[featureIndex]; }
    public Map<String, String> params() { return params; }
    public RandomForest model() { return model; }
}
