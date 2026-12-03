package com.capstone.detection.train;

import com.capstone.detection.feature.FeatureSchema;
import com.capstone.detection.support.Json;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 학습 결과를 reports/&lt;runId&gt;/ 에 저장한다.
 *
 * <pre>
 * REPORT.md                       : 보고서용 요약 (표 형식)
 * data_quality.json               : 전처리 통계
 * comparison.csv                  : 실험별 성능 비교
 * &lt;featureSet&gt;/metrics.json        : 전체 평가 지표
 * &lt;featureSet&gt;/confusion_matrix.csv
 * &lt;featureSet&gt;/feature_importance.csv
 * </pre>
 */
final class ReportWriter {

    private ReportWriter() {
    }

    static void write(TrainingService.TrainingRun run, TrainingOptions opt) throws IOException {
        Path dir = run.reportDir();
        Files.createDirectories(dir);

        Map<String, Object> quality = new LinkedHashMap<>();
        quality.put("dataQuality", run.quality());
        quality.put("trainCounts", run.trainCounts());
        quality.put("testCounts", run.testCounts());
        Json.write(dir.resolve("data_quality.json"), quality);

        StringBuilder cmp = new StringBuilder(
                "featureSet,featureCount,trainSize,accuracy,macroPrecision,macroRecall,macroF1,weightedF1,"
                        + "binaryPrecision,binaryRecall,binaryF1,falsePositiveRate,rocAuc,trainSeconds,flowsPerSecond\n");
        for (TrainingService.ExperimentResult r : run.experiments()) {
            EvaluationResult e = r.evaluation();
            cmp.append(String.join(",", r.featureSet().name(), String.valueOf(r.features().size()),
                    String.valueOf(r.trainSize()), d(e.accuracy()), d(e.macroPrecision()), d(e.macroRecall()),
                    d(e.macroF1()), d(e.weightedF1()), d(e.binary().precision()), d(e.binary().recall()),
                    d(e.binary().f1()), d(e.binary().falsePositiveRate()), d(e.binary().rocAuc()),
                    String.format("%.1f", r.trainSeconds()), String.format("%.0f", r.flowsPerSecond())))
                    .append('\n');

            Path sub = dir.resolve(r.featureSet().name());
            Files.createDirectories(sub);
            Json.write(sub.resolve("metrics.json"), e);
            Files.writeString(sub.resolve("confusion_matrix.csv"), confusionCsv(e), StandardCharsets.UTF_8);
            StringBuilder imp = new StringBuilder("feature,importance\n");
            for (TrainingService.FeatureImportance fi : r.importance()) {
                imp.append('"').append(fi.feature()).append("\",").append(d(fi.importance())).append('\n');
            }
            Files.writeString(sub.resolve("feature_importance.csv"), imp, StandardCharsets.UTF_8);
        }
        Files.writeString(dir.resolve("comparison.csv"), cmp, StandardCharsets.UTF_8);
        Files.writeString(dir.resolve("REPORT.md"), markdown(run, opt), StandardCharsets.UTF_8);
    }

    private static String confusionCsv(EvaluationResult e) {
        StringBuilder sb = new StringBuilder("actual\\predicted");
        for (String c : e.classes()) sb.append(',').append(c);
        sb.append('\n');
        for (int i = 0; i < e.classes().size(); i++) {
            sb.append(e.classes().get(i));
            for (long v : e.confusionMatrix()[i]) sb.append(',').append(v);
            sb.append('\n');
        }
        return sb.toString();
    }

    private static String markdown(TrainingService.TrainingRun run, TrainingOptions opt) {
        StringBuilder md = new StringBuilder();
        var q = run.quality();
        md.append("# Detection 학습 결과 리포트\n\n");
        md.append("- 실행 ID: `").append(run.runId()).append("`\n");
        md.append("- 알고리즘: Random Forest (Smile), 트리 ").append(opt.trees()).append("개, 최대 깊이 ")
                .append(opt.maxDepth()).append('\n');
        md.append("- 데이터: `").append(opt.data()).append("` (").append(q.files().size()).append("개 파일)\n");
        md.append("- 배포 모델: **").append(run.best().featureSet()).append("** (`")
                .append(run.best().bundle().version()).append("`)\n\n");

        md.append("## 1. 데이터 전처리\n\n| 항목 | 행 수 |\n|---|---:|\n");
        md.append("| 원본 전체 | ").append(fmt(q.totalRows())).append(" |\n");
        md.append("| 라벨 없음 제거 | ").append(fmt(q.missingLabelRows())).append(" |\n");
        md.append("| NaN / Infinity 포함 행 제거 | ").append(fmt(q.invalidValueRows())).append(" |\n");
        md.append("| 중복 행 제거 | ").append(fmt(q.duplicateRows())).append(" |\n");
        if (q.benignSampledOutRows() > 0) {
            md.append("| BENIGN 샘플링 제외 | ").append(fmt(q.benignSampledOutRows())).append(" |\n");
        }
        md.append("| **최종** | **").append(fmt(q.finalRows())).append("** |\n\n");

        md.append("### 라벨 분포 (그룹화 후)\n\n| 라벨 | 전체 | 학습 | 평가 |\n|---|---:|---:|---:|\n");
        for (var en : q.groupedLabelCounts().entrySet()) {
            md.append("| ").append(en.getKey()).append(" | ").append(fmt(en.getValue())).append(" | ")
                    .append(fmt(run.trainCounts().getOrDefault(en.getKey(), 0L))).append(" | ")
                    .append(fmt(run.testCounts().getOrDefault(en.getKey(), 0L))).append(" |\n");
        }
        if (opt.maxTrainPerClass() > 0) {
            md.append("\n> 학습 데이터는 클래스당 최대 ").append(fmt(opt.maxTrainPerClass()))
                    .append("개로 제한(언더샘플링)했고, 평가 데이터는 원래 분포를 유지했습니다.\n");
        }

        md.append("\n## 2. 실험별 성능 비교\n\n");
        md.append("| Feature 묶음 | 특징 수 | Accuracy | Macro Precision | Macro Recall | Macro F1 | 공격 탐지율 | 오탐률(FPR) | ROC-AUC | 학습 시간(초) |\n");
        md.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n");
        for (var r : run.experiments()) {
            var e = r.evaluation();
            md.append("| ").append(r.featureSet()).append(" | ").append(r.features().size()).append(" | ")
                    .append(p(e.accuracy())).append(" | ").append(p(e.macroPrecision())).append(" | ")
                    .append(p(e.macroRecall())).append(" | ").append(p(e.macroF1())).append(" | ")
                    .append(p(e.binary().recall())).append(" | ").append(p(e.binary().falsePositiveRate()))
                    .append(" | ").append(String.format("%.4f", e.binary().rocAuc())).append(" | ")
                    .append(String.format("%.1f", r.trainSeconds())).append(" |\n");
        }
        md.append("\n- ALL: 중복 컬럼(Fwd Header Length.1)만 제외한 전체 특징\n");
        md.append("- SELECTED: Packet Analysis 의 제외 후보 16개 제거 ")
                .append(FeatureSchema.PACKET_ANALYSIS_EXCLUDE_CANDIDATES).append('\n');
        md.append("- 학습 데이터에서 값이 하나뿐인 상수 특징은 자동으로 제거\n");

        for (var r : run.experiments()) {
            var e = r.evaluation();
            md.append("\n## 3. 상세 결과: ").append(r.featureSet()).append("\n\n");
            if (!r.droppedConstantFeatures().isEmpty()) {
                md.append("상수로 제거된 특징: ").append(r.droppedConstantFeatures()).append("\n\n");
            }
            md.append("### 클래스별 지표\n\n| 라벨 | Precision | Recall | F1 | 평가 표본 수 |\n|---|---:|---:|---:|---:|\n");
            for (var c : e.perClass()) {
                md.append("| ").append(c.label()).append(" | ").append(p(c.precision())).append(" | ")
                        .append(p(c.recall())).append(" | ").append(p(c.f1())).append(" | ")
                        .append(fmt(c.support())).append(" |\n");
            }
            var b = e.binary();
            md.append("\n### 정상 vs 공격 (이진)\n\n| 지표 | 값 |\n|---|---:|\n");
            md.append("| Accuracy | ").append(p(b.accuracy())).append(" |\n");
            md.append("| Precision | ").append(p(b.precision())).append(" |\n");
            md.append("| Recall (탐지율) | ").append(p(b.recall())).append(" |\n");
            md.append("| F1-score | ").append(p(b.f1())).append(" |\n");
            md.append("| False Positive Rate (오탐률) | ").append(p(b.falsePositiveRate())).append(" |\n");
            md.append("| TP / FP / TN / FN | ").append(fmt(b.truePositive())).append(" / ")
                    .append(fmt(b.falsePositive())).append(" / ").append(fmt(b.trueNegative())).append(" / ")
                    .append(fmt(b.falseNegative())).append(" |\n");

            md.append("\n### 혼동행렬 (행: 실제, 열: 예측)\n\n| 실제 \\ 예측 |");
            for (String c : e.classes()) md.append(' ').append(c).append(" |");
            md.append("\n|---|");
            md.append("---:|".repeat(e.classes().size()));
            md.append('\n');
            for (int i = 0; i < e.classes().size(); i++) {
                md.append("| **").append(e.classes().get(i)).append("** |");
                for (long v : e.confusionMatrix()[i]) md.append(' ').append(fmt(v)).append(" |");
                md.append('\n');
            }

            md.append("\n### 특징 중요도 상위 15개\n\n| 순위 | 특징 | 중요도 |\n|---:|---|---:|\n");
            List<TrainingService.FeatureImportance> top = r.importance().subList(0, Math.min(15, r.importance().size()));
            double total = r.importance().stream().mapToDouble(TrainingService.FeatureImportance::importance).sum();
            for (int i = 0; i < top.size(); i++) {
                md.append("| ").append(i + 1).append(" | ").append(top.get(i).feature()).append(" | ")
                        .append(String.format("%.2f%%", 100 * top.get(i).importance() / Math.max(total, 1e-12)))
                        .append(" |\n");
            }
            md.append("\n추론 속도: 약 ").append(String.format("%,.0f", r.flowsPerSecond())).append(" flows/초\n");
        }

        if (!q.missingFeatures().isEmpty()) {
            Set<String> missing = Set.copyOf(q.missingFeatures());
            md.append("\n> ⚠ CSV 에 없는 특징 ").append(missing.size()).append("개는 0으로 채웠습니다: ")
                    .append(missing).append('\n');
        }
        return md.toString();
    }

    private static String d(double v) {
        return Double.isNaN(v) ? "" : String.format("%.6f", v);
    }

    private static String p(double v) {
        return Double.isNaN(v) ? "-" : String.format("%.2f%%", v * 100);
    }

    private static String fmt(long v) {
        return String.format("%,d", v);
    }
}
