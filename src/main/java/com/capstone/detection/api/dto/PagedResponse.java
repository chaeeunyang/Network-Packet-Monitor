package com.capstone.detection.api.dto;

import java.util.List;

/**
 * 페이지네이션 응답 공통 래퍼.
 */
public record PagedResponse<T>(
        int page,
        int size,
        long totalElements,
        int totalPages,
        List<T> items) {
}
