package com.capstone.detection.model;

import com.capstone.detection.support.Json;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

/**
 * 모델 파일 저장/로드.
 *
 * <pre>
 * models/detection-model.ser   : ModelBundle (Java 직렬화)
 * models/model-metadata.json   : 사람이 읽을 수 있는 모델 정보
 * </pre>
 */
public final class ModelStore {

    public static final String MODEL_FILE = "detection-model.ser";
    public static final String METADATA_FILE = "model-metadata.json";

    private ModelStore() {
    }

    public static void save(Path modelDir, ModelBundle bundle, ModelMetadata metadata) throws IOException {
        Files.createDirectories(modelDir);
        Path tmp = modelDir.resolve(MODEL_FILE + ".tmp");
        try (ObjectOutputStream out = new ObjectOutputStream(new BufferedOutputStream(Files.newOutputStream(tmp)))) {
            out.writeObject(bundle);
        }
        Files.move(tmp, modelDir.resolve(MODEL_FILE), StandardCopyOption.REPLACE_EXISTING);
        Json.write(modelDir.resolve(METADATA_FILE), metadata);
    }

    public static ModelBundle loadBundle(Path modelDir) throws IOException {
        Path file = modelDir.resolve(MODEL_FILE);
        try (ObjectInputStream in = new ObjectInputStream(new BufferedInputStream(Files.newInputStream(file)))) {
            return (ModelBundle) in.readObject();
        } catch (ClassNotFoundException e) {
            throw new IOException("모델 파일 형식이 올바르지 않습니다: " + file, e);
        }
    }

    public static ModelMetadata loadMetadata(Path modelDir) throws IOException {
        Path file = modelDir.resolve(METADATA_FILE);
        if (!Files.exists(file)) {
            return null;
        }
        return Json.read(file, ModelMetadata.class);
    }

    public static boolean exists(Path modelDir) {
        return Files.exists(modelDir.resolve(MODEL_FILE));
    }
}
