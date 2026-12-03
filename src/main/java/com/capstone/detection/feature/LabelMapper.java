package com.capstone.detection.feature;

import java.util.List;
import java.util.Locale;

/**
 * CICIDS2017 원본 라벨(15종)을 공격 유형 그룹(9종)으로 묶는다.
 *
 * <pre>
 * BENIGN                                   -> BENIGN
 * DoS Hulk / GoldenEye / slowloris / Slowhttptest -> DoS
 * DDoS                                     -> DDoS
 * PortScan                                 -> PortScan
 * FTP-Patator / SSH-Patator                -> BruteForce
 * Web Attack – Brute Force / XSS / Sql Injection -> WebAttack
 * Bot                                      -> Bot
 * Infiltration                             -> Infiltration
 * Heartbleed                               -> Heartbleed
 * </pre>
 */
public final class LabelMapper {

    private LabelMapper() {
    }

    public static final String BENIGN = "BENIGN";

    /** 결과 출력 순서를 고정하기 위한 그룹 순서 */
    public static final List<String> GROUP_ORDER = List.of(
            BENIGN, "DoS", "DDoS", "PortScan", "BruteForce", "WebAttack", "Bot", "Infiltration", "Heartbleed");

    public static String group(String rawLabel) {
        if (rawLabel == null) {
            return null;
        }
        String s = rawLabel.strip();
        if (s.isEmpty()) {
            return null;
        }
        String u = s.toUpperCase(Locale.ROOT);
        if (u.equals("BENIGN")) return BENIGN;
        if (u.equals("DDOS")) return "DDoS";
        if (u.startsWith("DOS")) return "DoS";
        if (u.equals("PORTSCAN")) return "PortScan";
        if (u.contains("PATATOR")) return "BruteForce";
        if (u.startsWith("WEB ATTACK")) return "WebAttack";
        if (u.startsWith("BOT")) return "Bot";
        if (u.startsWith("INFILT")) return "Infiltration";
        if (u.startsWith("HEARTBLEED")) return "Heartbleed";
        return s;
    }

    public static boolean isBenign(String groupedLabel) {
        return BENIGN.equals(groupedLabel);
    }
}
