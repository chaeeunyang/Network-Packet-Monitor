package com.capstone.detection;

import com.capstone.detection.config.DetectionProperties;
import com.capstone.detection.data.SampleDataGenerator;
import com.capstone.detection.model.ModelManager;
import com.capstone.detection.predict.CompatibilityReport;
import com.capstone.detection.predict.DetectionService;
import com.capstone.detection.train.TrainingOptions;
import com.capstone.detection.train.TrainingService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;

/**
 * 명령줄 작업(--train, --check-compat, --generate-sample) 실행 및
 * 웹 서버 시작 시 모델 자동 로드 / 데모 모델 부트스트랩을 담당한다.
 */
@Component
public class AppStartupRunner implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AppStartupRunner.class);

    private final DetectionProperties properties;
    private final ModelManager modelManager;
    private final DetectionService detectionService;

    public AppStartupRunner(DetectionProperties properties,
                            ModelManager modelManager,
                            DetectionService detectionService) {
        this.properties = properties;
        this.modelManager = modelManager;
        this.detectionService = detectionService;
    }

    @Override
    public void run(ApplicationArguments args) throws Exception {
        if (args.containsOption("generate-sample")) {
            runGenerateSample(args);
            return;
        }
        if (args.containsOption("train")) {
            runTrain(args);
            return;
        }
        if (args.containsOption("check-compat")) {
            runCheckCompat(args);
            return;
        }

        // 일반 웹 서버 모드: 기존 모델 로드, 없으면 데모 모델 자동 생성
        boolean loaded = modelManager.reloadIfPresent();
        if (!loaded && properties.isAutoBootstrapDemo()) {
            bootstrapDemoModelAndData();
        } else if (loaded && modelManager.currentOrNull() != null
                && modelManager.currentOrNull().metadata() != null
                && modelManager.currentOrNull().metadata().isDemo()) {
            // 데모 모델인데 메모리에 시드 데이터가 비어 있으면 샘플 캡처 1회 탐지해 대시보드 초기 화면 구성
            Path captureCsv = Path.of(properties.getSampleDir()).resolve("sample_cicflowmeter_capture.csv");
            if (Files.exists(captureCsv)) {
                try (InputStream in = Files.newInputStream(captureCsv)) {
                    detectionService.detectCsv(in, captureCsv.getFileName().toString(), null, 200, true);
                }
            }
        }
    }

    private void runGenerateSample(ApplicationArguments args) throws Exception {
        int trainRows = intOpt(args, "rows", 3000);
        int captureRows = intOpt(args, "captureRows", 250);
        Path outDir = Path.of(strOpt(args, "out", properties.getSampleDir()));
        SampleDataGenerator.GeneratedPaths gen = SampleDataGenerator.generate(outDir, trainRows, captureRows, 42L);
        log.info("샘플 데이터 생성 완료:");
        log.info("  - 학습용 CSV : {}", gen.trainingCsv().toAbsolutePath());
        log.info("  - 캡처용 CSV : {}", gen.cicflowmeterCaptureCsv().toAbsolutePath());
    }

    private void runTrain(ApplicationArguments args) throws Exception {
        String dataStr = strOpt(args, "data", null);
        if (dataStr == null || dataStr.isBlank()) {
            throw new IllegalArgumentException("--train 실행 시 --data=<CSV파일 또는 폴더 경로> 옵션이 필요합니다.");
        }
        TrainingOptions.Mode mode = TrainingOptions.Mode.valueOf(
                strOpt(args, "mode", "COMPARE").toUpperCase(Locale.ROOT));
        TrainingOptions opt = new TrainingOptions(
                Path.of(dataStr),
                mode,
                intOpt(args, "trees", 100),
                intOpt(args, "maxDepth", 20),
                intOpt(args, "maxNodes", 2048),
                intOpt(args, "nodeSize", 5),
                dblOpt(args, "subsample", 1.0),
                intOpt(args, "maxTrainPerClass", 50_000),
                dblOpt(args, "testRatio", 0.2),
                dblOpt(args, "benignSampleRatio", 1.0),
                boolOpt(args, "useDestinationPort", false),
                longOpt(args, "seed", 42L),
                Path.of(strOpt(args, "modelDir", properties.getModelDir())),
                Path.of(strOpt(args, "reportDir", properties.getReportDir())));

        new TrainingService().run(opt);
    }

    private void runCheckCompat(ApplicationArguments args) throws Exception {
        String fileStr = strOpt(args, "file", null);
        if (fileStr == null || fileStr.isBlank()) {
            throw new IllegalArgumentException("--check-compat 실행 시 --file=<CSV경로> 옵션이 필요합니다.");
        }
        if (!modelManager.reloadIfPresent()) {
            bootstrapDemoModelOnly();
        }
        CompatibilityReport report = detectionService.checkCompatibility(Path.of(fileStr));
        log.info("=== Feature 호환성 점검 결과 ===");
        log.info("입력 컬럼 수: {}, 모델 요구 Feature: {}, 매칭된 Feature: {} ({}%)",
                report.totalCsvColumns(), report.requiredFeatures(), report.matchedFeatures(),
                String.format("%.1f", report.matchRatio() * 100));
        log.info("호환 판정: {}", report.compatible() ? "PASS (호환 가능)" : "WARN (누락 Feature 다수)");
        log.info("식별 컬럼 감지: {}", report.detectedIdColumns());
        if (!report.missingFeatures().isEmpty()) {
            log.info("누락된 Feature (학습 중앙값으로 대체됨): {}", report.missingFeatures());
        }
        if (!report.unmappedColumns().isEmpty()) {
            log.info("매핑되지 않은 기타 컬럼: {}", report.unmappedColumns());
        }
    }

    private void bootstrapDemoModelAndData() throws Exception {
        SampleDataGenerator.GeneratedPaths gen = bootstrapDemoModelOnly();
        try (InputStream in = Files.newInputStream(gen.cicflowmeterCaptureCsv())) {
            detectionService.detectCsv(in, gen.cicflowmeterCaptureCsv().getFileName().toString(), null, 200, true);
        }
        log.info("대시보드 연동용 데모 모델 및 초기 탐지 데이터 준비 완료! (실제 CICIDS2017 학습 시 자동 교체됨)");
    }

    private SampleDataGenerator.GeneratedPaths bootstrapDemoModelOnly() throws Exception {
        log.info("저장된 모델이 없어 대시보드 연동 테스트용 데모 모델을 자동 생성합니다...");
        Path sampleDir = Path.of(properties.getSampleDir());
        SampleDataGenerator.GeneratedPaths gen = SampleDataGenerator.generate(sampleDir, 2500, 200, 42L);

        TrainingOptions opt = new TrainingOptions(
                gen.trainingCsv(),
                TrainingOptions.Mode.COMPARE,
                60,
                16,
                512,
                5,
                1.0,
                10_000,
                0.2,
                1.0,
                false,
                42L,
                Path.of(properties.getModelDir()),
                Path.of(properties.getReportDir()));
        new TrainingService().run(opt);
        modelManager.reloadIfPresent();
        return gen;
    }

    private static String strOpt(ApplicationArguments args, String name, String def) {
        var vals = args.getOptionValues(name);
        return (vals == null || vals.isEmpty()) ? def : vals.getFirst();
    }

    private static int intOpt(ApplicationArguments args, String name, int def) {
        String s = strOpt(args, name, null);
        return s == null ? def : Integer.parseInt(s.strip());
    }

    private static long longOpt(ApplicationArguments args, String name, long def) {
        String s = strOpt(args, name, null);
        return s == null ? def : Long.parseLong(s.strip());
    }

    private static double dblOpt(ApplicationArguments args, String name, double def) {
        String s = strOpt(args, name, null);
        return s == null ? def : Double.parseDouble(s.strip());
    }

    private static boolean boolOpt(ApplicationArguments args, String name, boolean def) {
        String s = strOpt(args, name, null);
        return s == null ? def : Boolean.parseBoolean(s.strip());
    }
}
