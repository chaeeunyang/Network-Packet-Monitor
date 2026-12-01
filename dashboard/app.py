
import time

import pandas as pd
import plotly.express as px
import requests
import streamlit as st


API = "http://127.0.0.1:8000"
TYPE_LABELS = {
    "Wi-Fi": "Wi-Fi", "Ethernet": "이더넷",
    "Loopback": "로컬 컴퓨터 (localhost)", "기타": "기타",
}

st.set_page_config(page_title="네트워크 이상 탐지", page_icon="🌐", layout="wide")
st.title("🌐 네트워크 이상 탐지")
st.caption("로컬 네트워크 실시간 모니터링")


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


st.sidebar.header("수집 설정")
interface_data = get_api("/interfaces")

if interface_data is None:
    st.sidebar.error("백엔드에 연결할 수 없습니다.")
    st.sidebar.caption("별도 터미널에서 백엔드와 대시보드를 각각 실행해 주세요.")
    st.sidebar.code("python -m uvicorn backend.main:app --reload\nstreamlit run dashboard/app.py")
else:
    interfaces = interface_data.get("interfaces", [])
    if interfaces:
        available_types = list(dict.fromkeys(item["type"] for item in interfaces))
        preferred = "Wi-Fi" if "Wi-Fi" in available_types else available_types[0]
        selected_type = st.sidebar.radio(
            "연결 방식",
            available_types,
            format_func=lambda value: TYPE_LABELS.get(value, value),
            index=available_types.index(preferred),
            horizontal=True,
        )
        type_interfaces = [item for item in interfaces if item["type"] == selected_type]
        selected_interface = st.sidebar.selectbox(
            "네트워크 어댑터",
            type_interfaces,
            format_func=lambda item: item["description"],
        )
        st.sidebar.caption(f"어댑터 종류: {TYPE_LABELS.get(selected_type, selected_type)}")

        if st.sidebar.button("수집 시작", use_container_width=True):
            post_api("/capture/start", {"interface": selected_interface["name"]})
        if st.sidebar.button("수집 중지", use_container_width=True):
            post_api("/capture/stop")
    else:
        st.sidebar.warning("사용 가능한 네트워크 어댑터를 찾지 못했습니다.")

status = get_api("/status")
if status:
    running = status["running"]
    st.sidebar.write("상태:", "🟢 수집 중" if running else "🔴 중지됨")
    if status.get("capture_error"):
        st.sidebar.error(f"패킷 수집 오류: {status['capture_error']}")

st.subheader("네트워크 요약")
if status:
    col1, col2, col3 = st.columns(3)
    col1.metric("수집 패킷", f'{status["total_packets"]:,}')
    col2.metric("탐지된 이상", f'{status["total_anomalies"]:,}')
    col3.metric("수집 상태", "수집 중" if running else "중지됨")

traffic = get_api("/stats")
if traffic and traffic["data"]:
    df = pd.DataFrame(traffic["data"])
    st.subheader("실시간 트래픽")
    latest = df.iloc[-1]
    col1, col2 = st.columns(2)
    col1.metric("초당 패킷 수", f'{latest["pps"]:,.1f}')
    col2.metric("초당 전송량", f'{latest["bps"]:,.0f} bps')
    chart_df = df.copy()
    chart_df["timestamp"] = pd.to_datetime(chart_df["timestamp"])

    pps_chart = px.line(chart_df, x="timestamp", y="pps", title="초당 패킷 수")
    pps_chart.update_layout(xaxis_title="시각", yaxis_title="패킷/초")
    pps_chart.update_traces(hovertemplate="시각: %{x}<br>패킷/초: %{y}<extra></extra>")
    st.plotly_chart(pps_chart, use_container_width=True)

    bps_chart = px.line(chart_df, x="timestamp", y="bps", title="초당 전송량")
    bps_chart.update_layout(xaxis_title="시각", yaxis_title="비트/초")
    bps_chart.update_traces(hovertemplate="시각: %{x}<br>비트/초: %{y}<extra></extra>")
    st.plotly_chart(bps_chart, use_container_width=True)

    st.subheader("프로토콜 분포")
    protocol_df = pd.DataFrame({
        "프로토콜": ["TCP", "UDP", "ICMP", "기타"],
        "개수": [df["tcp_count"].sum(), df["udp_count"].sum(),
                 df["icmp_count"].sum(), df["other_count"].sum()],
    })
    st.plotly_chart(
        px.pie(protocol_df, names="프로토콜", values="개수", title="프로토콜 분포"),
        use_container_width=True,
    )
    with st.expander("트래픽 기록 보기"):
        traffic_labels = {
            "id": "기록 번호", "timestamp": "시각", "packet_count": "패킷 수",
            "byte_count": "데이터 크기(바이트)", "pps": "패킷/초",
            "bps": "비트/초", "tcp_count": "TCP",
            "udp_count": "UDP", "icmp_count": "ICMP",
            "other_count": "기타",
        }
        st.dataframe(
            df.rename(columns=traffic_labels),
            use_container_width=True,
            hide_index=True,
        )
else:
    st.info("트래픽 데이터를 기다리는 중입니다. 먼저 네트워크 수집을 시작해 주세요.")

st.subheader("이상 탐지 기록")
anomalies = get_api("/anomalies")
if anomalies and anomalies["data"]:
    anomaly_df = pd.DataFrame(anomalies["data"])
    anomaly_labels = {
        "id": "기록 번호", "timestamp": "시각", "anomaly_type": "이상 유형",
        "severity": "심각도", "description": "설명", "source": "탐지 방식",
    }
    anomaly_df = anomaly_df.rename(columns=anomaly_labels)
    if "이상 유형" in anomaly_df:
        anomaly_df["이상 유형"] = anomaly_df["이상 유형"].replace(
            {"PPS_SPIKE": "초당 패킷 급증", "BPS_SPIKE": "전송량 급증",
             "ML_ANOMALY": "머신러닝 이상 탐지"}
        )
    if "심각도" in anomaly_df:
        anomaly_df["심각도"] = anomaly_df["심각도"].replace(
            {"HIGH": "높음", "MEDIUM": "보통", "LOW": "낮음"}
        )
    if "탐지 방식" in anomaly_df:
        anomaly_df["탐지 방식"] = anomaly_df["탐지 방식"].replace(
            {"STATISTICAL": "통계 분석", "ISOLATION_FOREST": "머신러닝"}
        )
    st.dataframe(anomaly_df, use_container_width=True, hide_index=True)
else:
    st.success("기록된 이상 탐지 이벤트가 없습니다.")

if st.sidebar.checkbox("자동 새로고침", value=True):
    time.sleep(2)
    st.rerun()
