package com.capstone.detection.support;

import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * 파일 입출력용 JSON 유틸 (Jackson 3).
 */
public final class Json {

    private static final JsonMapper MAPPER = JsonMapper.builder()
            .enable(SerializationFeature.INDENT_OUTPUT)
            .build();

    private Json() {
    }

    public static void write(Path file, Object value) throws IOException {
        if (file.getParent() != null) {
            Files.createDirectories(file.getParent());
        }
        try {
            MAPPER.writeValue(file.toFile(), value);
        } catch (RuntimeException e) {
            throw new IOException("JSON 저장 실패: " + file, e);
        }
    }

    public static <T> T read(Path file, Class<T> type) throws IOException {
        try {
            return MAPPER.readValue(file.toFile(), type);
        } catch (RuntimeException e) {
            throw new IOException("JSON 읽기 실패: " + file, e);
        }
    }
}
