package com.capstone.detection.train;

import com.capstone.detection.data.TrainingDataLoader;
import com.capstone.detection.data.TrainingDataset;
import com.capstone.detection.feature.FeatureSchema;
import com.capstone.detection.feature.FeatureSet;
import com.capstone.detection.model.ModelBundle;
import com.capstone.detection.model.ModelMetadata;
import com.capstone.detection.model.ModelStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import smile.base.cart.SplitRule;
import smile.classification.RandomForest;
import smile.data.DataFrame;
import smile.data.formula.Formula;
import smile.data.vector.IntVector;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.stream.IntStream;
import java.util.stream.LongStream;

/**
 * 학습 파이프라인: 데이터 로드 → 층화 분할 → 클래스별 표본 제한 → Random Forest 학습 → 평가 → 저장.
 */
public class TrainingService {

    private static final Logger log = LoggerFactory.getLogger(TrainingService.class);
    private static final String LABEL_COLUMN = "__label__";

    /**
     * 실험 1건(특징 묶음 1개)의 결과.
     */
    public record ExperimentResult(
            FeatureSet featureSet,
            List<String> features,
            List<String> droppedConstantFeatures,
            int trainSize,
            double trainSeconds,
            double predictSeconds,
            double flowsPerSecond,
            EvaluationResult evaluation,
            List<FeatureImportance> importance,
            ModelBundle bundle) {
    }

    public record FeatureImportance(String feature, double importance) {
    }

    public record TrainingRun(
            String runId,
            Path reportDir,
            TrainingDataset.DataQualityReport quality,
            Map<String, Long> trainCounts,
            Map<String, Long> testCounts,
            List<ExperimentResult> experiments,
            ExperimentResult best) {
    }

    public TrainingRun run(TrainingOptions opt) throws IOException {
        String runId = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss"));
        log.info("=== 학습 시작 (runId={}) ===", runId);
        log.info("옵션: {}", opt);

        // 1. 데이터 로드 (ALL 후보 특징으로 한 번만 읽고, SELECTED 는 부분집합으로 사용)
        List<String> candidates = FeatureSchema.candidateFeatures(FeatureSet.ALL, opt.useDestinationPort());
        TrainingDataset ds = new TrainingDataLoader(candidates, opt.benignSampleRatio(), opt.seed()).load(opt.data());
        List<String> classes = ds.classNames();
        int benignIndex = classes.indexOf("BENIGN");
        if (benignIndex < 0) {
            throw new IllegalStateException("BENIGN 라벨이 없습니다. 데이터를 확인하세요.");
        }

        // 2. 층화 분할 (모든 실험에서 동일한 분할 사용 → 공정한 비교)
        int[][] split = stratifiedSplit(ds.y(), classes.size(), opt.testRatio(), opt.seed());
        int[] trainIdx = capPerClass(split[0], ds.y(), classes.size(), benignIndex, opt.maxTrainPerClass(), opt.seed());
        int[] testIdx = split[1];
        Map<String, Long> trainCounts = countByClass(trainIdx, ds.y(), classes);
        Map<String, Long> testCounts = countByClass(testIdx, ds.y(), classes);
        log.info("학습 데이터: {}행 {}", trainIdx.length, trainCounts);
        log.info("평가 데이터: {}행 {}", testIdx.length, testCounts);

        // 3. 실험
        List<ExperimentResult> results = new ArrayList<>();
        for (FeatureSet fs : opt.mode().featureSets()) {
            results.add(runExperiment(fs, ds, trainIdx, testIdx, benignIndex, opt, runId));
        }

        // 4. 최고 모델 선택 (macro F1, 동점이면 특징 수가 적은 쪽)
        ExperimentResult best = results.stream()
                .max(Comparator.comparingDouble((ExperimentResult r) -> r.evaluation().macroF1())
                        .thenComparing(r -> -r.features().size()))
                .orElseThrow();

        ModelBundle bundle = best.bundle();
        ModelMetadata metadata = new ModelMetadata(bundle.version(), bundle.trainedAt(), bundle.algorithm(),
                bundle.featureSet(), bundle.featureNames().size(), bundle.featureNames(), bundle.classNames(),
                bundle.params(), best.evaluation().summary());
        ModelStore.save(opt.modelDir(), bundle, metadata);
        log.info("모델 저장: {} (featureSet={}, macroF1={})",
                opt.modelDir().resolve(ModelStore.MODEL_FILE).toAbsolutePath(), best.featureSet(),
                String.format("%.4f", best.evaluation().macroF1()));

        Path runDir = opt.reportDir().resolve(runId);
        TrainingRun run = new TrainingRun(runId, runDir, ds.quality(), trainCounts, testCounts, results, best);
        ReportWriter.write(run, opt);
        log.info("리포트 저장: {}", runDir.toAbsolutePath());
        return run;
    }

    private ExperimentResult runExperiment(FeatureSet fs, TrainingDataset ds, int[] trainIdx, int[] testIdx,
                                           int benignIndex, TrainingOptions opt, String runId) {
        log.info("--- 실험: featureSet={} ---", fs);
        List<String> classes = ds.classNames();

        // 특징 선택
        List<String> wanted = FeatureSchema.candidateFeatures(fs, opt.useDestinationPort());
        List<Integer> cols = new ArrayList<>();
        for (String f : wanted) {
            int idx = ds.featureNames().indexOf(f);
            if (idx >= 0) cols.add(idx);
        }

        // 학습 데이터에서 값이 하나뿐인(상수) 특징 제거
        List<String> dropped = new ArrayList<>();
        List<Integer> kept = new ArrayList<>();
        for (int c : cols) {
            float first = ds.x()[trainIdx[0]][c];
            boolean constant = true;
            for (int i : trainIdx) {
                if (ds.x()[i][c] != first) {
                    constant = false;
                    break;
                }
            }
            if (constant) dropped.add(ds.featureNames().get(c));
            else kept.add(c);
        }
        if (!dropped.isEmpty()) {
            log.info("상수 특징 제거 {}개: {}", dropped.size(), dropped);
        }
        int[] colIdx = kept.stream().mapToInt(Integer::intValue).toArray();
        List<String> featureNames = kept.stream().map(ds.featureNames()::get).toList();
        int p = colIdx.length;

        // 학습 행렬
        double[][] xtr = new double[trainIdx.length][];
        int[] ytr = new int[trainIdx.length];
        for (int i = 0; i < trainIdx.length; i++) {
            xtr[i] = row(ds.x()[trainIdx[i]], colIdx);
            ytr[i] = ds.y()[trainIdx[i]];
        }
        double[] medians = medians(xtr, p);

        DataFrame df = DataFrame.of(xtr, featureNames.toArray(String[]::new))
                .merge(IntVector.of(LABEL_COLUMN, ytr));
        Formula formula = Formula.lhs(LABEL_COLUMN);
        int mtry = Math.max(1, (int) Math.floor(Math.sqrt(p)));
        int[] classWeight = new int[classes.size()];
        Arrays.fill(classWeight, 1);

        log.info("Random Forest 학습: trees={}, mtry={}, maxDepth={}, maxNodes={}, 특징 {}개, 학습 {}행",
                opt.trees(), mtry, opt.maxDepth(), opt.maxNodes(), p, trainIdx.length);
        long t0 = System.nanoTime();
        RandomForest rf = RandomForest.fit(formula, df, opt.trees(), mtry, SplitRule.GINI,
                opt.maxDepth(), opt.maxNodes(), opt.nodeSize(), opt.subsample(), classWeight,
                LongStream.range(opt.seed(), opt.seed() + opt.trees()));
        double trainSec = (System.nanoTime() - t0) / 1e9;
        log.info("학습 완료: {}초", String.format("%.1f", trainSec));
        xtr = null; // 메모리 해제

        Map<String, String> params = new LinkedHashMap<>();
        params.put("trees", String.valueOf(opt.trees()));
        params.put("mtry", String.valueOf(mtry));
        params.put("maxDepth", String.valueOf(opt.maxDepth()));
        params.put("maxNodes", String.valueOf(opt.maxNodes()));
        params.put("nodeSize", String.valueOf(opt.nodeSize()));
        params.put("subsample", String.valueOf(opt.subsample()));
        params.put("maxTrainPerClass", String.valueOf(opt.maxTrainPerClass()));
        params.put("testRatio", String.valueOf(opt.testRatio()));
        params.put("benignSampleRatio", String.valueOf(opt.benignSampleRatio()));
        params.put("useDestinationPort", String.valueOf(opt.useDestinationPort()));
        params.put("seed", String.valueOf(opt.seed()));
        params.put("trainSize", String.valueOf(trainIdx.length));

        boolean isSample = opt.data().getFileName() != null
                && opt.data().getFileName().toString().startsWith("sample_");
        String prefix = isSample ? "demo-rf-" : "rf-";
        String version = prefix + fs.name().toLowerCase() + "-" + runId;
        ModelBundle bundle = new ModelBundle(version, Instant.now(), "RandomForest(Smile)", fs,
                featureNames, classes, medians, params, rf);

        // 평가
        int[] yTrue = new int[testIdx.length];
        int[] yPred = new int[testIdx.length];
        double[] attackProb = new double[testIdx.length];
        long t1 = System.nanoTime();
        IntStream.range(0, testIdx.length).parallel().forEach(i -> {
            int r = testIdx[i];
            double[] proba = bundle.predictProba(row(ds.x()[r], colIdx));
            yTrue[i] = ds.y()[r];
            yPred[i] = argmax(proba);
            attackProb[i] = 1.0 - proba[benignIndex];
        });
        double predictSec = (System.nanoTime() - t1) / 1e9;
        EvaluationResult eval = Evaluator.evaluate(yTrue, yPred, attackProb, classes, benignIndex);
        log.info("평가: accuracy={}, macroF1={}, 공격 탐지율(recall)={}, 오탐률(FPR)={}",
                f4(eval.accuracy()), f4(eval.macroF1()), f4(eval.binary().recall()),
                f4(eval.binary().falsePositiveRate()));

        double[] imp = rf.importance();
        List<FeatureImportance> importance = new ArrayList<>();
        for (int j = 0; j < Math.min(imp.length, featureNames.size()); j++) {
            importance.add(new FeatureImportance(featureNames.get(j), imp[j]));
        }
        importance.sort(Comparator.comparingDouble(FeatureImportance::importance).reversed());

        return new ExperimentResult(fs, featureNames, dropped, trainIdx.length, trainSec, predictSec,
                testIdx.length / Math.max(predictSec, 1e-9), eval, importance, bundle);
    }

    // ---------------------------------------------------------------- 유틸

    private static double[] row(float[] src, int[] cols) {
        double[] r = new double[cols.length];
        for (int j = 0; j < cols.length; j++) r[j] = src[cols[j]];
        return r;
    }

    static int argmax(double[] a) {
        int best = 0;
        for (int i = 1; i < a.length; i++) if (a[i] > a[best]) best = i;
        return best;
    }

    private static double[] medians(double[][] x, int p) {
        double[] med = new double[p];
        int n = x.length;
        // 표본이 매우 많으면 최대 200,000행만 사용
        int step = Math.max(1, n / 200_000);
        int m = (n + step - 1) / step;
        double[] col = new double[m];
        for (int j = 0; j < p; j++) {
            int k = 0;
            for (int i = 0; i < n && k < m; i += step) col[k++] = x[i][j];
            double[] c = Arrays.copyOf(col, k);
            Arrays.sort(c);
            med[j] = k == 0 ? 0 : (k % 2 == 1 ? c[k / 2] : (c[k / 2 - 1] + c[k / 2]) / 2.0);
        }
        return med;
    }

    /** 클래스별로 testRatio 만큼 평가용으로 분리. 표본이 2개 미만인 클래스는 전부 학습용. */
    static int[][] stratifiedSplit(int[] y, int k, double testRatio, long seed) {
        List<List<Integer>> byClass = new ArrayList<>();
        for (int c = 0; c < k; c++) byClass.add(new ArrayList<>());
        for (int i = 0; i < y.length; i++) byClass.get(y[i]).add(i);
        Random rnd = new Random(seed);
        List<Integer> train = new ArrayList<>(), test = new ArrayList<>();
        for (List<Integer> idx : byClass) {
            java.util.Collections.shuffle(idx, rnd);
            int nTest = idx.size() < 2 ? 0 : Math.max(1, (int) Math.round(idx.size() * testRatio));
            nTest = Math.min(nTest, idx.size() - 1);
            test.addAll(idx.subList(0, Math.max(nTest, 0)));
            train.addAll(idx.subList(Math.max(nTest, 0), idx.size()));
        }
        return new int[][]{
                train.stream().mapToInt(Integer::intValue).toArray(),
                test.stream().mapToInt(Integer::intValue).toArray()};
    }

    /**
     * 학습 데이터에서 공격 클래스당 표본 수를 maxPerClass 로 제한하되,
     * BENIGN 은 공격 총합보다 적게 축소되어 사전확률(Prior)이 역전되지 않도록 최대 4배(최소 180,000건)까지 허용한다.
     */
    static int[] capPerClass(int[] idx, int[] y, int k, int benignIndex, int maxPerClass, long seed) {
        if (maxPerClass <= 0) return idx;
        int benignCap = Math.max(maxPerClass * 4, 180_000);
        List<List<Integer>> byClass = new ArrayList<>();
        for (int c = 0; c < k; c++) byClass.add(new ArrayList<>());
        for (int i : idx) byClass.get(y[i]).add(i);
        Random rnd = new Random(seed + 1);
        List<Integer> out = new ArrayList<>();
        for (int c = 0; c < k; c++) {
            List<Integer> list = byClass.get(c);
            int limit = (c == benignIndex) ? benignCap : maxPerClass;
            if (list.size() > limit) {
                java.util.Collections.shuffle(list, rnd);
                out.addAll(list.subList(0, limit));
            } else {
                out.addAll(list);
            }
        }
        java.util.Collections.shuffle(out, rnd);
        return out.stream().mapToInt(Integer::intValue).toArray();
    }

    private static Map<String, Long> countByClass(int[] idx, int[] y, List<String> classes) {
        long[] c = new long[classes.size()];
        for (int i : idx) c[y[i]]++;
        Map<String, Long> m = new LinkedHashMap<>();
        for (int i = 0; i < classes.size(); i++) m.put(classes.get(i), c[i]);
        return m;
    }

    private static String f4(double v) {
        return String.format("%.4f", v);
    }
}
