import pandas as pd
import requests
import streamlit as st


API = "http://127.0.0.1:8000"
LOCAL_TIMEZONE = "Asia/Seoul"

TYPE_LABELS = {
    "Wi-Fi": "Wi-Fi",
    "Ethernet": "이더넷",
    "Loopback": "로컬 컴퓨터 (localhost)",
    "기타": "기타",
}

# PacketAnalysis 브랜치의 CICIDS2017 라벨 분포 및 Feature 선별 분석표에서 확인한 값을 사용
CICIDS_TOTAL_ROWS = 2_830_743
CICIDS_BENIGN_ROWS = 2_273_097
CICIDS_ATTACK_ROWS = 557_646
CICIDS_SOURCE_FILES = 8
CICIDS_EXPECTED_FILES = 9
CICIDS_DUPLICATE_ROWS = 308_381

CICIDS_ATTACKS = [
    ("DDoS", 128_027, "분산 서비스 거부 트래픽"),
    ("PortScan", 158_930, "다수 포트 탐색·정찰 트래픽"),
    ("Bot", 1_966, "봇 감염 호스트의 제어·통신 패턴"),
    ("DoS GoldenEye", 10_293, "웹 서비스 자원 고갈형 DoS"),
    ("DoS Hulk", 231_073, "HTTP 요청을 이용한 대량 DoS"),
    ("DoS Slowhttptest", 5_499, "느린 HTTP 연결을 이용한 DoS"),
    ("DoS slowloris", 5_796, "연결을 오래 유지하는 저속 DoS"),
    ("FTP-Patator", 7_938, "FTP 인증 정보 대입 시도"),
    ("SSH-Patator", 5_897, "SSH 인증 정보 대입 시도"),
    ("Heartbleed", 11, "TLS heartbeat 취약점 악용 라벨"),
    ("Infiltration", 36, "내부 침투 행위 라벨"),
    ("Web Attack · Brute Force", 1_507, "웹 로그인 대입 시도"),
    ("Web Attack · SQL Injection", 21, "SQL Injection 시도"),
    ("Web Attack · XSS", 652, "Cross-site scripting 시도"),
]

FEATURE_GROUPS = [
    ("유지 후보", 37, "모델 입력 후보로 유지"),
    ("제외 후보", 16, "상수·중복 등으로 제외 검토"),
    ("추가 검토", 25, "모델 성능 비교 후 판단"),
    ("ML 입력 제외", 2, "Label, source_file 메타데이터"),
]

EVENT_GUIDES = {
    "PPS_SPIKE": {
        "title": "패킷 급증",
        "candidate": "DoS / DDoS 계열 의심 신호",
        "signal": "평소 기준선보다 초당 패킷 수(PPS)가 크게 증가했습니다.",
        "next": "출발지별 패킷 비율, 연결 수, SYN 패킷 비율, 목적지 포트 분포를 확인하세요.",
    },
    "BPS_SPIKE": {
        "title": "전송량 급증",
        "candidate": "대용량 트래픽 또는 DoS 계열 의심 신호",
        "signal": "평소 기준선보다 초당 전송량(BPS)이 크게 증가했습니다.",
        "next": "상위 송·수신 호스트, Flow Bytes/s, Flow Duration, 패킷 크기 분포를 확인하세요.",
    },
    "ML_ANOMALY": {
        "title": "비정상 트래픽 패턴",
        "candidate": "공격 유형 미분류",
        "signal": "Isolation Forest가 패킷·바이트·프로토콜 집계의 조합을 평소와 다른 패턴으로 분류했습니다.",
        "next": "원본 Flow의 목적지 포트, 연결 지속 시간, TCP 플래그, 송·수신 패킷 수를 함께 확인하세요.",
    },
}

SEVERITY_LABELS = {"HIGH": "높음", "MEDIUM": "보통", "LOW": "낮음"}
SOURCE_LABELS = {"STATISTICAL": "통계 기준선", "ISOLATION_FOREST": "Isolation Forest"}


st.set_page_config(
    page_title="네트워크 이상 탐지",
    page_icon="🌐",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.title("🌐 네트워크 이상 탐지")
st.caption("실시간 트래픽 모니터링과 CICIDS2017 분석 결과를 함께 확인합니다.")


def get_api(endpoint):
    try:
        response = requests.get(f"{API}{endpoint}", timeout=3)
        response.raise_for_status()
        return response.json()
    except requests.RequestException:
        return None


def post_api(endpoint, data=None):
    try:
        response = requests.post(f"{API}{endpoint}", json=data, timeout=5)
        response.raise_for_status()
        st.sidebar.success("요청을 처리했습니다.")
        return response.json()
    except requests.RequestException as error:
        detail = error.response.text if error.response is not None else str(error)
        st.sidebar.error(f"API 요청 실패: {detail}")
        return None


with st.sidebar:
    st.header("패킷 수집")
    interface_data = get_api("/interfaces")

    if interface_data is None:
        st.error("백엔드에 연결할 수 없습니다.", icon=":material/cloud_off:")
        st.caption("API와 대시보드가 각각 실행 중인지 확인해 주세요.")
        st.code("python -m uvicorn backend.main:app --reload\nstreamlit run dashboard/app.py")
    else:
        interfaces = interface_data.get("interfaces", [])
        if interfaces:
            available_types = list(dict.fromkeys(item["type"] for item in interfaces))
            preferred_type = "Wi-Fi" if "Wi-Fi" in available_types else available_types[0]
            selected_type = st.selectbox(
                "연결 방식",
                available_types,
                index=available_types.index(preferred_type),
                format_func=lambda value: TYPE_LABELS.get(value, value),
                key="interface_type",
            )
            type_interfaces = [item for item in interfaces if item["type"] == selected_type]
            selected_interface = st.selectbox(
                "네트워크 어댑터",
                type_interfaces,
                format_func=lambda item: item["description"],
                key="network_interface",
            )

            start_col, stop_col = st.columns(2)
            if start_col.button("수집 시작", type="primary", width="stretch"):
                post_api("/capture/start", {"interface": selected_interface["name"]})
            if stop_col.button("수집 중지", width="stretch"):
                post_api("/capture/stop")
        else:
            st.warning("사용 가능한 네트워크 어댑터를 찾지 못했습니다.")

    status = get_api("/status")
    if status is not None:
        is_running = status.get("running", False)
        st.badge(
            "수집 중" if is_running else "중지됨",
            icon=":material/sensors:" if is_running else ":material/pause_circle:",
            color="green" if is_running else "gray",
        )
        if status.get("interface"):
            st.caption(f"선택된 어댑터: {status['interface']}")
        if status.get("capture_error"):
            st.error(f"패킷 수집 오류: {status['capture_error']}")

    auto_refresh = st.toggle("2초마다 화면 갱신", value=True, key="auto_refresh")
    st.divider()
    st.caption("CICIDS2017 통계는 분석표 요약입니다. 라이브 이벤트의 공격 유형은 후보로 표시됩니다.")


refresh_interval = "2s" if auto_refresh else None


@st.fragment(run_every=refresh_interval)
def render_live_dashboard():
    status_data = get_api("/status")
    traffic = get_api("/stats")

    st.subheader("실시간 요약")
    if status_data is None:
        st.error("백엔드 상태를 가져오지 못했습니다.", icon=":material/cloud_off:")
    else:
        running = status_data.get("running", False)
        metrics = st.columns(3)
        metrics[0].metric("수집 패킷", f"{status_data.get('total_packets', 0):,}", border=True)
        metrics[1].metric("탐지 이벤트", f"{status_data.get('total_anomalies', 0):,}", border=True)
        metrics[2].metric("수집 상태", "수집 중" if running else "중지됨", border=True)

    if not traffic or not traffic.get("data"):
        st.info("트래픽 기록이 없습니다. 네트워크 수집을 시작해 주세요.", icon=":material/info:")
        return

    traffic_df = pd.DataFrame(traffic["data"])
    if "timestamp" in traffic_df:
        traffic_df["timestamp"] = pd.to_datetime(
            traffic_df["timestamp"], errors="coerce", utc=True
        ).dt.tz_convert(LOCAL_TIMEZONE)
    latest = traffic_df.iloc[-1]

    st.subheader("트래픽 흐름")
    current_metrics = st.columns(2)
    current_metrics[0].metric("초당 패킷", f"{latest.get('pps', 0):,.1f} pps", border=True)
    current_metrics[1].metric("초당 전송량", f"{latest.get('bps', 0):,.0f} bps", border=True)

    chart_col, protocol_col = st.columns([2, 1])
    with chart_col:
        with st.container(border=True):
            st.markdown("**초당 패킷 수**")
            st.line_chart(
                traffic_df,
                x="timestamp",
                y="pps",
                height=280,
                alt="최근 네트워크 초당 패킷 수 변화",
            )
    with protocol_col:
        with st.container(border=True):
            st.markdown("**프로토콜 분포**")
            protocol_columns = ["tcp_count", "udp_count", "icmp_count", "other_count"]
            protocol_names = {"tcp_count": "TCP", "udp_count": "UDP", "icmp_count": "ICMP", "other_count": "기타"}
            protocol_data = pd.DataFrame(
                {
                    "프로토콜": [protocol_names[column] for column in protocol_columns],
                    "패킷 수": [int(traffic_df[column].fillna(0).sum()) for column in protocol_columns],
                }
            )
            st.bar_chart(
                protocol_data,
                x="패킷 수",
                y="프로토콜",
                horizontal=True,
                sort="-패킷 수",
                height=280,
                alt="수집 기록의 프로토콜별 패킷 수",
            )

    with st.expander("최근 트래픽 기록 보기"):
        traffic_labels = {
            "id": "기록 번호",
            "timestamp": "시각",
            "packet_count": "패킷 수",
            "byte_count": "데이터 크기(바이트)",
            "pps": "패킷/초",
            "bps": "비트/초",
            "tcp_count": "TCP",
            "udp_count": "UDP",
            "icmp_count": "ICMP",
            "other_count": "기타",
        }
        st.dataframe(
            traffic_df.rename(columns=traffic_labels),
            hide_index=True,
            height=340,
            width="stretch",
            alt="최근 네트워크 트래픽 기록",
        )


@st.fragment(run_every=refresh_interval)
def render_event_history():
    anomaly_response = get_api("/anomalies")
    st.subheader("탐지 이벤트 기록")
    st.caption("최근 저장된 이벤트를 자세히 보여줍니다. 이름이 붙은 공격 유형은 탐지 신호를 바탕으로 한 후보입니다.")

    if anomaly_response is None:
        st.error("탐지 기록을 가져오지 못했습니다.", icon=":material/cloud_off:")
        return

    events = anomaly_response.get("data", [])
    if not events:
        st.success("저장된 탐지 이벤트가 없습니다.", icon=":material/check_circle:")
        return

    events_df = pd.DataFrame(events)
    events_df["anomaly_type"] = events_df.get("anomaly_type", pd.Series(dtype=str)).fillna("UNKNOWN")
    events_df["severity"] = events_df.get("severity", pd.Series(dtype=str)).fillna("LOW")
    events_df["timestamp"] = pd.to_datetime(
        events_df.get("timestamp"), errors="coerce", utc=True
    ).dt.tz_convert(LOCAL_TIMEZONE)
    events_df = events_df.sort_values("timestamp", ascending=False, na_position="last")

    summary = st.columns(3)
    summary[0].metric("조회한 이벤트", f"{len(events_df):,}건", border=True)
    summary[1].metric("높음", f"{int((events_df['severity'] == 'HIGH').sum()):,}건", border=True)
    summary[2].metric("유형", f"{events_df['anomaly_type'].nunique():,}종", border=True)

    filter_col, type_col = st.columns(2)
    severity_options = [value for value in ("HIGH", "MEDIUM", "LOW") if value in set(events_df["severity"])]
    selected_severities = filter_col.multiselect(
        "심각도 필터",
        severity_options,
        default=severity_options,
        format_func=lambda value: SEVERITY_LABELS.get(value, value),
        key="event_severity_filter",
    )
    type_options = list(dict.fromkeys(events_df["anomaly_type"].tolist()))
    selected_types = type_col.multiselect(
        "탐지 신호 필터",
        type_options,
        default=type_options,
        format_func=lambda value: EVENT_GUIDES.get(value, {"title": value})["title"],
        key="event_type_filter",
    )

    filtered = events_df[
        events_df["severity"].isin(selected_severities)
        & events_df["anomaly_type"].isin(selected_types)
    ]
    if filtered.empty:
        st.info("선택한 조건에 맞는 이벤트가 없습니다.", icon=":material/filter_alt_off:")
        return

    st.caption(f"필터 결과 {len(filtered):,}건 · 최신 이벤트부터 표시")
    for _, event in filtered.head(30).iterrows():
        event_type = str(event.get("anomaly_type", "UNKNOWN"))
        guide = EVENT_GUIDES.get(
            event_type,
            {
                "title": event_type,
                "candidate": "추가 확인 필요",
                "signal": "등록된 세부 설명이 없는 이벤트입니다.",
                "next": "패킷·Flow 기록과 탐지 규칙을 확인하세요.",
            },
        )
        severity = str(event.get("severity", "LOW"))
        source = str(event.get("source", ""))
        event_time = event.get("timestamp")
        time_label = event_time.strftime("%Y-%m-%d %H:%M:%S KST") if pd.notna(event_time) else "시각 정보 없음"

        with st.container(border=True):
            title_col, severity_col = st.columns([4, 1])
            with title_col:
                st.markdown(f"### {guide['title']}")
                st.caption(f"이벤트 #{event.get('id', '—')} · {time_label}")
            with severity_col:
                color = {"HIGH": "red", "MEDIUM": "orange", "LOW": "blue"}.get(severity, "gray")
                st.badge(
                    SEVERITY_LABELS.get(severity, severity),
                    icon=":material/warning:",
                    color=color,
                )

            detail_col, candidate_col = st.columns([3, 2])
            with detail_col:
                st.markdown("**관찰된 신호**")
                st.write(guide["signal"])
                st.markdown("**이벤트 설명**")
                st.write(str(event.get("description") or "설명이 기록되지 않았습니다."))
            with candidate_col:
                st.markdown("**공격 유형 후보**")
                st.write(guide["candidate"])
                st.caption(f"탐지 방식: {SOURCE_LABELS.get(source, source or '알 수 없음')}")

            with st.expander("판단 근거와 추가 확인 항목"):
                st.write(guide["next"])
                st.caption(
                    "현재 수집기는 IP·포트·Flow 단위 특징을 저장하지 않습니다. "
                    "따라서 이 후보만으로 특정 공격을 확정하지 않습니다."
                )

    if len(filtered) > 30:
        st.caption("화면에는 최신 30건을 표시했습니다. 아래 표에서 조회된 전체 기록을 확인할 수 있습니다.")
    with st.expander("조회된 이벤트 전체 표"):
        raw_labels = {
            "id": "기록 번호",
            "timestamp": "시각(KST)",
            "anomaly_type": "탐지 신호",
            "severity": "심각도",
            "description": "설명",
            "source": "탐지 방식",
        }
        display_df = filtered.copy()
        display_df["anomaly_type"] = display_df["anomaly_type"].map(
            lambda value: EVENT_GUIDES.get(value, {"title": value})["title"]
        )
        display_df["severity"] = display_df["severity"].map(
            lambda value: SEVERITY_LABELS.get(value, value)
        )
        display_df["source"] = display_df["source"].map(
            lambda value: SOURCE_LABELS.get(value, value)
        )
        st.dataframe(
            display_df.rename(columns=raw_labels),
            hide_index=True,
            height=360,
            width="stretch",
            alt="필터가 적용된 탐지 이벤트 전체 기록",
        )


live_tab, dataset_tab, events_tab = st.tabs(
    ["실시간 모니터링", "CICIDS2017 분석", "탐지 이벤트"]
)

with live_tab:
    render_live_dashboard()

with dataset_tab:
    st.subheader("CICIDS2017 데이터셋 요약")
    st.caption("PacketAnalysis 브랜치의 Label 분포·Feature 선별 분석 엑셀을 기준으로 표시합니다.")

    overview = st.columns(4)
    overview[0].metric("분석 행", f"{CICIDS_TOTAL_ROWS:,}", border=True)
    overview[1].metric("정상 트래픽", f"{CICIDS_BENIGN_ROWS / CICIDS_TOTAL_ROWS:.1%}", border=True)
    overview[2].metric("공격 트래픽", f"{CICIDS_ATTACK_ROWS:,}건", border=True)
    overview[3].metric("공격 라벨", f"{len(CICIDS_ATTACKS)}종", border=True)

    label_df = pd.DataFrame(CICIDS_ATTACKS, columns=["공격 라벨", "건수", "설명"])
    label_df["전체 비율(%)"] = (label_df["건수"] / CICIDS_TOTAL_ROWS * 100).round(4)
    distribution_col, note_col = st.columns([3, 2])
    with distribution_col:
        with st.container(border=True):
            st.markdown("**공격 라벨별 건수**")
            st.bar_chart(
                label_df.sort_values("건수", ascending=False),
                x="건수",
                y="공격 라벨",
                horizontal=True,
                sort="-건수",
                height=500,
                alt="CICIDS2017의 공격 라벨별 데이터 행 수",
            )
    with note_col:
        with st.container(border=True):
            st.markdown("**분석 범위와 주의점**")
            st.write(f"분석표에는 요청된 {CICIDS_EXPECTED_FILES}개 중 {CICIDS_SOURCE_FILES}개 원본 CSV가 포함되어 있습니다.")
            st.write(f"정상 행은 {CICIDS_BENIGN_ROWS:,}건({CICIDS_BENIGN_ROWS / CICIDS_TOTAL_ROWS:.1%}), 공격 행은 {CICIDS_ATTACK_ROWS:,}건({CICIDS_ATTACK_ROWS / CICIDS_TOTAL_ROWS:.1%})입니다.")
            st.write(f"분석표에서 중복 행 {CICIDS_DUPLICATE_ROWS:,}건을 확인했습니다. 원본 데이터는 유지하고, 학습 전 처리 정책을 정해야 합니다.")
            st.warning(
                "이 분포는 CICIDS2017 오프라인 데이터셋의 통계입니다. "
                "현재 실시간 수집 이벤트의 공격 유형 예측 결과는 아닙니다.",
                title="라이브 탐지와 데이터셋 분석 구분",
            )

    st.subheader("공격 라벨 분포 상세")
    st.dataframe(
        label_df.sort_values("건수", ascending=False),
        hide_index=True,
        height=420,
        width="stretch",
        alt="CICIDS2017 공격 유형별 개수와 전체 데이터 비율",
    )

    st.subheader("Feature 선별 결과")
    feature_df = pd.DataFrame(FEATURE_GROUPS, columns=["분류", "Feature 수", "분석표의 권고"])
    feature_col, quality_col = st.columns([2, 3])
    with feature_col:
        st.dataframe(
            feature_df,
            hide_index=True,
            height=220,
            width="stretch",
            alt="Feature 선별 분석의 유지·제외·검토 항목 수",
        )
    with quality_col:
        st.info(
            "분석표는 상수·중복 Feature, NaN·Infinity 값, 중복 행과 클래스 불균형을 "
            "모델 적용 전 점검 대상으로 제시합니다. 최종 Feature는 Detection 단계의 "
            "성능 비교 후 결정하도록 되어 있습니다.",
            title="모델 적용 전 점검",
        )

    with st.expander("데이터셋 공격 유형 설명"):
        st.dataframe(
            label_df[["공격 라벨", "설명", "건수", "전체 비율(%)"]].sort_values(
                "건수", ascending=False
            ),
            hide_index=True,
            height=420,
            width="stretch",
            alt="CICIDS2017 공격 라벨의 의미와 분포",
        )

with events_tab:
    render_event_history()
