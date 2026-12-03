package com.capstone.detection.model;

import com.capstone.detection.config.DetectionProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicReference;

/**
 * 실행 중인 서버에서 활성 모델(ModelBundle + ModelMetadata)을 관리한다.
 * 재학습 후 서버 재시작 없이 reload() 로 교체할 수 있다.
 */
@Component
public class ModelManager {

    private static final Logger log = LoggerFactory.getLogger(ModelManager.class);

    public record LoadedModel(ModelBundle bundle, ModelMetadata metadata) {
    }

    private final DetectionProperties properties;
    private final AtomicReference<LoadedModel> active = new AtomicReference<>();

    public ModelManager(DetectionProperties properties) {
        this.properties = properties;
    }

    public Path modelDir() {
        return Path.of(properties.getModelDir());
    }

    public synchronized boolean reloadIfPresent() {
        Path dir = modelDir();
        if (!ModelStore.exists(dir)) {
            log.info("저장된 모델이 아직 없습니다: {}", dir.toAbsolutePath());
            return false;
        }
        try {
            ModelBundle bundle = ModelStore.loadBundle(dir);
            ModelMetadata meta = ModelStore.loadMetadata(dir);
            if (meta == null) {
                meta = new ModelMetadata(bundle.version(), bundle.trainedAt(), bundle.algorithm(),
                        bundle.featureSet(), bundle.featureNames().size(), bundle.featureNames(),
                        bundle.classNames(), bundle.params(), null);
            }
            active.set(new LoadedModel(bundle, meta));
            log.info("모델 로드 완료: version={}, features={}개, classes={}",
                    bundle.version(), bundle.featureNames().size(), bundle.classNames());
            return true;
        } catch (IOException e) {
            log.error("모델 로드 실패: {}", e.getMessage(), e);
            return false;
        }
    }

    public boolean isReady() {
        return active.get() != null;
    }

    public LoadedModel requireModel() {
        LoadedModel loaded = active.get();
        if (loaded == null) {
            throw new IllegalStateException("로드된 침입 탐지 모델이 없습니다. 먼저 모델을 학습하거나 데모 부트스트랩을 활성화하세요.");
        }
        return loaded;
    }

    public LoadedModel currentOrNull() {
        return active.get();
    }
}
