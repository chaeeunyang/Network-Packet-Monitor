package com.capstone.detection.capture;

import java.util.List;

/**
 * 로컬 네트워크 인터페이스(어댑터) 정보.
 *
 * @param name        인터페이스 식별자 (예: \Device\NPF_{...}, eth0, sim0)
 * @param description 사람이 읽기 쉬운 어댑터 설명
 * @param type        Wi-Fi / Ethernet / Loopback / Simulation / 기타
 * @param addresses   할당된 IP 주소 목록
 * @param loopback    루프백 여부
 * @param up          활성 여부
 */
public record NetworkInterfaceInfo(
        String name,
        String description,
        String type,
        List<String> addresses,
        boolean loopback,
        boolean up) {
}
