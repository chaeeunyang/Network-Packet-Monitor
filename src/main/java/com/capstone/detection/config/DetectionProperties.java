package com.capstone.detection.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.List;

/**
 * application.properties 의 "detection.*" 설정값.
 */
@ConfigurationProperties(prefix = "detection")
public class DetectionProperties {

    /** 학습된 모델(.ser)과 메타데이터(.json) 저장 폴더 */
    private String modelDir = "models";

    /** 학습 결과 리포트 저장 폴더 */
    private String reportDir = "reports";

    /** 탐지 결과 파일(CSV/JSON) 저장 폴더 */
    private String resultDir = "results";

    /** 탐지 결과를 파일로도 저장할지 여부 */
    private boolean saveResultFiles = true;

    /** 공격 판정 임계값: 1 - P(BENIGN) 가 이 값 이상이면 공격 */
    private double attackThreshold = 0.5;

    /** 메모리에 보관할 최근 탐지 결과 수 (대시보드 조회용) */
    private int recentResultCapacity = 50_000;

    /** 메모리에 보관할 최근 배치(업로드) 수 */
    private int recentBatchCapacity = 100;

    /** 대시보드에서 호출을 허용할 Origin 목록 (CORS) */
    private List<String> corsAllowedOrigins = new ArrayList<>(List.of("*"));

    /** 학습된 모델이 없을 때 서버 시작 시 샘플 데이터로 데모 모델을 자동 생성할지 여부 (대시보드 연동 테스트용) */
    private boolean autoBootstrapDemo = true;

    /** 샘플 CSV 저장 폴더 */
    private String sampleDir = "sample-data";

    /** 실시간 모니터링 SQLite DB 경로 */
    private String dbPath = "data/network_monitor.db";

    /** 실시간 트래픽 통계 및 탐지 윈도우 주기 (초) */
    private int windowSeconds = 10;

    /** Flow 비활성 타임아웃 (초): 이 시간 동안 패킷이 없으면 Flow 종료 후 ML 탐지 수행 */
    private int flowIdleTimeoutSeconds = 15;

    /** Flow 최대 지속 시간 (초): 장시간 연결도 주기적으로 잘라 ML 탐지 수행 */
    private int flowMaxDurationSeconds = 60;

    /** 통계 기반 급증 탐지 최소 기준 윈도우 수 */
    private int minBaselineSamples = 5;

    /** 통계 기반 급증 판정 Z-Score 임계값 */
    private double zScoreThreshold = 3.0;

    /** 단시간 포트 스캔 의심 판정 기준 (단일 출발지 IP -> 서로 다른 목적지 포트 수) */
    private int portScanDistinctPortsThreshold = 15;

    /** SYN Flood 의심 판정 기준 (단일 윈도우 내 SYN 패킷 수) */
    private int synFloodCountThreshold = 50;

    public String getModelDir() { return modelDir; }
    public void setModelDir(String modelDir) { this.modelDir = modelDir; }

    public String getReportDir() { return reportDir; }
    public void setReportDir(String reportDir) { this.reportDir = reportDir; }

    public String getResultDir() { return resultDir; }
    public void setResultDir(String resultDir) { this.resultDir = resultDir; }

    public boolean isSaveResultFiles() { return saveResultFiles; }
    public void setSaveResultFiles(boolean saveResultFiles) { this.saveResultFiles = saveResultFiles; }

    public double getAttackThreshold() { return attackThreshold; }
    public void setAttackThreshold(double attackThreshold) { this.attackThreshold = attackThreshold; }

    public int getRecentResultCapacity() { return recentResultCapacity; }
    public void setRecentResultCapacity(int recentResultCapacity) { this.recentResultCapacity = recentResultCapacity; }

    public int getRecentBatchCapacity() { return recentBatchCapacity; }
    public void setRecentBatchCapacity(int recentBatchCapacity) { this.recentBatchCapacity = recentBatchCapacity; }

    public List<String> getCorsAllowedOrigins() { return corsAllowedOrigins; }
    public void setCorsAllowedOrigins(List<String> corsAllowedOrigins) { this.corsAllowedOrigins = corsAllowedOrigins; }

    public boolean isAutoBootstrapDemo() { return autoBootstrapDemo; }
    public void setAutoBootstrapDemo(boolean autoBootstrapDemo) { this.autoBootstrapDemo = autoBootstrapDemo; }

    public String getSampleDir() { return sampleDir; }
    public void setSampleDir(String sampleDir) { this.sampleDir = sampleDir; }

    public String getDbPath() { return dbPath; }
    public void setDbPath(String dbPath) { this.dbPath = dbPath; }

    public int getWindowSeconds() { return windowSeconds; }
    public void setWindowSeconds(int windowSeconds) { this.windowSeconds = windowSeconds; }

    public int getFlowIdleTimeoutSeconds() { return flowIdleTimeoutSeconds; }
    public void setFlowIdleTimeoutSeconds(int flowIdleTimeoutSeconds) { this.flowIdleTimeoutSeconds = flowIdleTimeoutSeconds; }

    public int getFlowMaxDurationSeconds() { return flowMaxDurationSeconds; }
    public void setFlowMaxDurationSeconds(int flowMaxDurationSeconds) { this.flowMaxDurationSeconds = flowMaxDurationSeconds; }

    public int getMinBaselineSamples() { return minBaselineSamples; }
    public void setMinBaselineSamples(int minBaselineSamples) { this.minBaselineSamples = minBaselineSamples; }

    public double getZScoreThreshold() { return zScoreThreshold; }
    public void setZScoreThreshold(double zScoreThreshold) { this.zScoreThreshold = zScoreThreshold; }

    public int getPortScanDistinctPortsThreshold() { return portScanDistinctPortsThreshold; }
    public void setPortScanDistinctPortsThreshold(int portScanDistinctPortsThreshold) { this.portScanDistinctPortsThreshold = portScanDistinctPortsThreshold; }

    public int getSynFloodCountThreshold() { return synFloodCountThreshold; }
    public void setSynFloodCountThreshold(int synFloodCountThreshold) { this.synFloodCountThreshold = synFloodCountThreshold; }
}
