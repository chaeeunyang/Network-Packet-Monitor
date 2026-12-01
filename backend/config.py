
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"

DATA_DIR.mkdir(exist_ok=True)

DB_PATH = DATA_DIR / "network_monitor.db"

# 통계 분석 시간 단위
WINDOW_SECONDS = 10

# 통계 기반 탐지 설정
MIN_BASELINE_SAMPLES = 10
Z_SCORE_THRESHOLD = 3.0

# 머신러닝 설정
ML_MIN_SAMPLES = 30
ML_CONTAMINATION = 0.05

# 로컬 전용 API
API_HOST = "127.0.0.1"
API_PORT = 8000
