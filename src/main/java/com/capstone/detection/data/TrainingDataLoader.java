package com.capstone.detection.data;

import com.capstone.detection.feature.FeatureSchema;
import com.capstone.detection.feature.LabelMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.stream.Stream;

/**
 * CICIDS2017 CSV(또는 Packet Analysis 의 ml_data/*.csv.gz 파티션)를 읽어 학습 데이터로 정제한다.
 *
 * <p>전처리 단계 (Packet Analysis 전달사항 반영)</p>
 * <ol>
 *   <li>컬럼명 앞뒤 공백 제거 및 표준 이름 매핑</li>
 *   <li>중복 컬럼(Fwd Header Length.1) 제외</li>
 *   <li>NaN / Infinity 가 포함된 행 제거</li>
 *   <li>완전 중복 행 제거 (특징 값 + 라벨 기준)</li>
 *   <li>원본 라벨 15종 → 공격 유형 9종 그룹화</li>
 * </ol>
 */
public class TrainingDataLoader {

    private static final Logger log = LoggerFactory.getLogger(TrainingDataLoader.class);

    private final List<String> candidateFeatures;
    private final double benignSampleRatio;
    private final long seed;

    /**
     * @param candidateFeatures 읽을 특징 목록
     * @param benignSampleRatio BENIGN 행을 읽을 때 남길 비율 (1.0 = 전부). 메모리가 부족할 때 낮춘다.
     */
    public TrainingDataLoader(List<String> candidateFeatures, double benignSampleRatio, long seed) {
        this.candidateFeatures = List.copyOf(candidateFeatures);
        this.benignSampleRatio = benignSampleRatio;
        this.seed = seed;
    }

    public TrainingDataset load(Path input) throws IOException {
        List<Path> files = listCsvFiles(input);
        if (files.isEmpty()) {
            throw new IOException("CSV 파일을 찾을 수 없습니다: " + input.toAbsolutePath());
        }

        int nf = candidateFeatures.size();
        List<float[]> rows = new ArrayList<>(1 << 20);
        IntList labels = new IntList(1 << 20);
        Map<String, Integer> groupIndex = new HashMap<>();
        List<String> groupNames = new ArrayList<>();
        Map<String, Long> rawCounts = new LinkedHashMap<>();
        LongHashSet seen = new LongHashSet(1 << 21);
        Set<String> missingFeatures = new LinkedHashSet<>();
        Random random = new Random(seed);

        long total = 0, missingLabel = 0, invalid = 0, duplicate = 0, sampledOut = 0;

        for (Path file : files) {
            long fileRows = 0;
            try (CsvReader reader = CsvReader.open(file)) {
                String[] mapped = FeatureSchema.mapHeader(reader.header());
                int labelIdx = indexOf(mapped, FeatureSchema.LABEL);
                if (labelIdx < 0) {
                    throw new IOException("Label 컬럼이 없습니다: " + file);
                }
                int[] featureIdx = new int[nf];
                for (int j = 0; j < nf; j++) {
                    featureIdx[j] = indexOf(mapped, candidateFeatures.get(j));
                    if (featureIdx[j] < 0) {
                        missingFeatures.add(candidateFeatures.get(j));
                    }
                }

                String[] fields;
                while ((fields = reader.next()) != null) {
                    total++;
                    fileRows++;
                    String raw = labelIdx < fields.length ? fields[labelIdx].strip() : "";
                    String group = LabelMapper.group(raw);
                    if (group == null) {
                        missingLabel++;
                        continue;
                    }
                    rawCounts.merge(raw, 1L, Long::sum);

                    if (LabelMapper.isBenign(group) && benignSampleRatio < 1.0
                            && random.nextDouble() >= benignSampleRatio) {
                        sampledOut++;
                        continue;
                    }

                    float[] row = new float[nf];
                    boolean ok = true;
                    for (int j = 0; j < nf; j++) {
                        int k = featureIdx[j];
                        double v = (k >= 0 && k < fields.length) ? CsvReader.parseNumber(fields[k]) : 0.0;
                        if (Double.isNaN(v)) {
                            ok = false;
                            break;
                        }
                        row[j] = (float) v;
                    }
                    if (!ok) {
                        invalid++;
                        continue;
                    }

                    Integer gi = groupIndex.get(group);
                    if (gi == null) {
                        gi = groupNames.size();
                        groupIndex.put(group, gi);
                        groupNames.add(group);
                    }
                    if (!seen.add(LongHashSet.hash(row, gi))) {
                        duplicate++;
                        continue;
                    }
                    rows.add(row);
                    labels.add(gi);
                }
            }
            log.info("읽음: {} ({}행)", file.getFileName(), fileRows);
        }

        if (!missingFeatures.isEmpty()) {
            log.warn("CSV 에 없는 특징 {}개 (0으로 채움): {}", missingFeatures.size(), missingFeatures);
        }

        // 라벨 순서를 고정 (BENIGN 이 0번)
        List<String> ordered = new ArrayList<>();
        for (String g : LabelMapper.GROUP_ORDER) {
            if (groupIndex.containsKey(g)) {
                ordered.add(g);
            }
        }
        for (String g : groupNames) {
            if (!ordered.contains(g)) {
                ordered.add(g);
            }
        }
        int[] remap = new int[groupNames.size()];
        for (int i = 0; i < groupNames.size(); i++) {
            remap[i] = ordered.indexOf(groupNames.get(i));
        }
        int[] y = labels.toArray();
        for (int i = 0; i < y.length; i++) {
            y[i] = remap[y[i]];
        }

        Map<String, Long> groupedCounts = new LinkedHashMap<>();
        long[] counts = new long[ordered.size()];
        for (int v : y) {
            counts[v]++;
        }
        for (int i = 0; i < ordered.size(); i++) {
            groupedCounts.put(ordered.get(i), counts[i]);
        }

        TrainingDataset.DataQualityReport quality = new TrainingDataset.DataQualityReport(
                files.stream().map(p -> p.getFileName().toString()).toList(),
                total, missingLabel, invalid, duplicate, sampledOut, y.length,
                rawCounts, groupedCounts, List.copyOf(missingFeatures));

        log.info("전처리 완료: 전체 {}행 → NaN/Inf 제거 {}행, 중복 제거 {}행, 최종 {}행",
                total, invalid, duplicate, y.length);
        log.info("라벨 분포: {}", groupedCounts);

        return new TrainingDataset(candidateFeatures, rows.toArray(float[][]::new), y, ordered, quality);
    }

    static List<Path> listCsvFiles(Path input) throws IOException {
        if (Files.isRegularFile(input)) {
            return List.of(input);
        }
        if (!Files.isDirectory(input)) {
            throw new IOException("경로가 존재하지 않습니다: " + input.toAbsolutePath());
        }
        try (Stream<Path> s = Files.walk(input)) {
            return s.filter(Files::isRegularFile)
                    .filter(p -> {
                        String n = p.getFileName().toString().toLowerCase(Locale.ROOT);
                        return n.endsWith(".csv") || n.endsWith(".csv.gz");
                    })
                    .sorted()
                    .toList();
        }
    }

    private static int indexOf(String[] arr, String value) {
        for (int i = 0; i < arr.length; i++) {
            if (value.equals(arr[i])) {
                return i;
            }
        }
        return -1;
    }

    /** 박싱 없는 int 리스트 */
    private static final class IntList {
        private int[] data;
        private int size;

        IntList(int cap) {
            data = new int[cap];
        }

        void add(int v) {
            if (size == data.length) {
                data = Arrays.copyOf(data, data.length * 2);
            }
            data[size++] = v;
        }

        int[] toArray() {
            return Arrays.copyOf(data, size);
        }
    }
}
