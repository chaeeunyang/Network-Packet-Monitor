(() => {
  const LABEL_COLORS = {
    BENIGN: "#10b981",
    DDoS: "#f43f5e",
    DoS: "#fb7185",
    PortScan: "#f59e0b",
    BruteForce: "#a855f7",
    WebAttack: "#38bdf8",
    Bot: "#eab308",
    Infiltration: "#ec4899",
    Heartbleed: "#ef4444"
  };

  const SOURCE_LABELS = {
    SNIFFING_RULE: "🕵️ 스니핑·정찰 규칙",
    CICIDS_RF_FLOW: "🤖 CICIDS2017 ML",
    STATISTICAL: "📈 통계 급증",
    ISOLATION_FOREST: "🌲 IsolationForest"
  };

  const state = {
    interfaces: [],
    selectedIfaceType: "ALL",
    uploadMode: "csv",
    anomalySource: "",
    flowPage: 0,
    flowPageSize: 30,
    flowTotalPages: 1,
    lastFlows: [],
    trafficSeries: []
  };

  const $ = (id) => document.getElementById(id);

  function toast(msg) {
    const el = document.createElement("div");
    el.className = "toast";
    el.textContent = msg;
    $("toastArea").appendChild(el);
    setTimeout(() => el.remove(), 3500);
  }

  async function apiGet(url) {
    const res = await fetch(url);
    if (!res.ok) throw new Error(await res.text());
    return res.json();
  }

  async function apiPostJson(url, body) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: body ? JSON.stringify(body) : "{}"
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.message || data.detail || `HTTP ${res.status}`);
    return data;
  }

  // ---------------------------------------------------------------- 인터페이스 목록 로드
  async function loadInterfaces() {
    try {
      const data = await apiGet("/interfaces");
      state.interfaces = data.interfaces || [];
      renderInterfaceSelect();
    } catch (e) {
      console.error("인터페이스 조회 실패:", e);
    }
  }

  function renderInterfaceSelect() {
    const sel = $("ifaceSelect");
    const prev = sel.value;
    const filtered = state.selectedIfaceType === "ALL"
      ? state.interfaces
      : state.interfaces.filter((i) => i.type === state.selectedIfaceType);

    sel.innerHTML = "";
    const list = filtered.length > 0 ? filtered : state.interfaces;
    for (const item of list) {
      const opt = document.createElement("option");
      opt.value = item.name;
      const ipPart = item.addresses && item.addresses.length > 0 ? ` [${item.addresses[0]}]` : "";
      opt.textContent = `[${item.type}] ${item.description}${ipPart}`;
      sel.appendChild(opt);
    }
    if (prev && [...sel.options].some((o) => o.value === prev)) {
      sel.value = prev;
    } else if ([...sel.options].some((o) => o.value === "sim0")) {
      sel.value = "sim0";
    }
  }

  // ---------------------------------------------------------------- 대시보드 통합 갱신
  async function refreshAll() {
    try {
      const ov = await apiGet("/api/v1/dashboard/overview?recentTraffic=40&recentAnomalies=30&recentBatches=15");
      $("serverBadge").className = "pill pill-online";
      $("serverBadge").textContent = "● 서버 정상 연결";

      renderCaptureStatus(ov.captureStatus);
      renderModelBadgeAndKpi(ov);
      renderTrafficLineChart(ov.recentTrafficWindows || []);
      renderDonutChart(ov.trafficSummary?.labelCounts || {});
      renderProtocolAndSeverityBars(ov.recentTrafficWindows || [], ov.trafficSummary?.severityCounts || {});
      renderTopRankings(ov.trafficSummary);
      renderBatchesTable(ov.recentBatches || []);

      await Promise.all([loadAnomaliesTable(), loadFlowsTable()]);
    } catch (e) {
      $("serverBadge").className = "pill pill-offline";
      $("serverBadge").textContent = "● 서버 연결 끊김";
    }
  }

  function renderCaptureStatus(cs) {
    if (!cs) return;
    $("npcapBadge").textContent = cs.npcap_available ? "Npcap 드라이버 활성" : "Npcap 미감지 (시뮬레이터/PCAP 사용 가능)";
    $("startCaptureBtn").disabled = cs.running;
    $("stopCaptureBtn").disabled = !cs.running;

    if (cs.running) {
      $("captureBadge").className = "pill pill-active";
      $("captureBadge").textContent = `🟢 수집 중 (${cs.interface})`;
    } else {
      $("captureBadge").className = "pill pill-idle";
      $("captureBadge").textContent = "⚪ 수집 대기";
    }

    const errBox = $("captureErrorBox");
    if (cs.capture_error) {
      errBox.textContent = cs.capture_error;
      errBox.classList.remove("hidden");
    } else {
      errBox.classList.add("hidden");
    }

    $("curIfaceText").textContent = cs.interface || "-";
    $("curPktText").textContent = Number(cs.total_packets || 0).toLocaleString();
    $("curActiveFlowText").textContent = Number(cs.active_flows || 0).toLocaleString();
    $("curTotalFlowText").textContent = Number(cs.total_flows || 0).toLocaleString();

    $("kpiPackets").textContent = Number(cs.total_packets || 0).toLocaleString();
    $("kpiPacketsSub").textContent = `활성 Flow ${cs.active_flows || 0}개 · 완료 ${cs.total_flows || 0}개`;
    $("kpiAnomalies").textContent = Number(cs.total_anomalies || 0).toLocaleString();
  }

  function renderModelBadgeAndKpi(ov) {
    const ts = ov.trafficSummary || { totalFlows: 0, benignCount: 0, attackCount: 0, attackRatio: 0 };
    const total = ts.totalFlows || 0;
    const benignRatio = total > 0 ? ((ts.benignCount / total) * 100).toFixed(1) : "0.0";
    const attackRatio = ((ts.attackRatio || 0) * 100).toFixed(1);

    $("kpiTotalFlows").textContent = total.toLocaleString();
    $("kpiBatchesSub").textContent = `최근 배치 ${(ov.recentBatches || []).length}건`;
    $("kpiBenign").textContent = Number(ts.benignCount || 0).toLocaleString();
    $("kpiBenignRatio").textContent = `정상 비율 ${benignRatio}%`;
    $("kpiAttack").textContent = Number(ts.attackCount || 0).toLocaleString();
    $("kpiAttackRatio").textContent = `공격 비율 ${attackRatio}%`;

    const mb = $("modelBadge");
    if (ov.modelReady) {
      mb.textContent = ov.demoModel ? `데모 모델 (${ov.modelSummary?.featureSet || ""})` : `본 학습 모델 (${ov.modelVersion})`;
    } else {
      mb.textContent = "모델 미준비";
    }

    const ev = ov.modelSummary?.evaluation;
    if (ev) {
      $("kpiModelF1").textContent = `${(ev.macroF1 * 100).toFixed(2)}%`;
      $("kpiModelAcc").textContent = `Acc ${(ev.accuracy * 100).toFixed(2)}% · AUC ${ev.rocAuc.toFixed(3)}`;
    }
  }

  // ---------------------------------------------------------------- 실시간 라인 차트 (Canvas)
  function renderTrafficLineChart(windows) {
    state.trafficSeries = windows;
    const canvas = $("trafficLineCanvas");
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(320, rect.width);
    const h = 220;
    canvas.width = w * dpr;
    canvas.height = h * dpr;
    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, w, h);

    if (!windows || windows.length === 0) {
      $("trafficChartMeta").textContent = "실시간 수집을 시작하면 윈도우별 PPS · Kbps 추이가 표시됩니다.";
      ctx.fillStyle = "#64748b";
      ctx.font = "13px sans-serif";
      ctx.textAlign = "center";
      ctx.fillText("아직 실시간 수집 윈도우 기록이 없습니다 (위에서 [실시간 수집 시작]을 눌러보세요)", w / 2, h / 2);
      return;
    }

    const latest = windows[windows.length - 1];
    $("trafficChartMeta").textContent =
      `최신 PPS: ${latest.pps.toFixed(1)} pkt/s · 전송률: ${(latest.bps / 1000).toFixed(1)} Kbps (총 ${windows.length}개 구간)`;

    const pad = { l: 48, r: 48, t: 16, b: 28 };
    const cw = w - pad.l - pad.r;
    const ch = h - pad.t - pad.b;

    const ppsArr = windows.map((d) => d.pps || 0);
    const kbpsArr = windows.map((d) => (d.bps || 0) / 1000.0);
    const maxPps = Math.max(10, ...ppsArr) * 1.15;
    const maxKbps = Math.max(10, ...kbpsArr) * 1.15;

    // 격자선
    ctx.strokeStyle = "rgba(148, 163, 184, 0.14)";
    ctx.lineWidth = 1;
    for (let i = 0; i <= 4; i++) {
      const y = pad.t + (ch * i) / 4;
      ctx.beginPath();
      ctx.moveTo(pad.l, y);
      ctx.lineTo(w - pad.r, y);
      ctx.stroke();

      ctx.fillStyle = "#64748b";
      ctx.font = "11px sans-serif";
      ctx.textAlign = "right";
      ctx.fillText(Math.round(maxPps * (1 - i / 4)).toString(), pad.l - 6, y + 4);
      ctx.textAlign = "left";
      ctx.fillText(`${Math.round(maxKbps * (1 - i / 4))}K`, w - pad.r + 6, y + 4);
    }

    const xAt = (idx) =>
      windows.length === 1 ? pad.l + cw / 2 : pad.l + (cw * idx) / (windows.length - 1);

    drawSeries(ctx, ppsArr, maxPps, xAt, pad.t, ch, "#38bdf8", "rgba(56, 189, 248, 0.14)");
    drawSeries(ctx, kbpsArr, maxKbps, xAt, pad.t, ch, "#10b981", "rgba(16, 185, 129, 0.10)");

    // X축 시각 라벨
    ctx.fillStyle = "#64748b";
    ctx.font = "11px sans-serif";
    ctx.textAlign = "center";
    const step = Math.max(1, Math.floor(windows.length / 5));
    for (let i = 0; i < windows.length; i += step) {
      const t = (windows[i].timestamp || "").slice(11, 19);
      ctx.fillText(t, xAt(i), h - 8);
    }
  }

  function drawSeries(ctx, vals, maxVal, xAt, top, ch, strokeColor, fillColor) {
    ctx.beginPath();
    vals.forEach((v, i) => {
      const x = xAt(i);
      const y = top + ch - (v / maxVal) * ch;
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = strokeColor;
    ctx.lineWidth = 2.2;
    ctx.stroke();

    ctx.lineTo(xAt(vals.length - 1), top + ch);
    ctx.lineTo(xAt(0), top + ch);
    ctx.closePath();
    ctx.fillStyle = fillColor;
    ctx.fill();
  }

  // ---------------------------------------------------------------- 유형 분포 도넛 차트
  function renderDonutChart(labelCounts) {
    const canvas = $("labelDonutCanvas");
    const ctx = canvas.getContext("2d");
    const entries = Object.entries(labelCounts).filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1]);
    const total = entries.reduce((s, [, v]) => s + v, 0);

    ctx.clearRect(0, 0, canvas.width, canvas.height);
    const cx = 90, cy = 90, r = 72, inner = 45;

    if (total === 0) {
      ctx.beginPath();
      ctx.arc(cx, cy, r, 0, Math.PI * 2);
      ctx.strokeStyle = "#1e293b";
      ctx.lineWidth = 22;
      ctx.stroke();
      $("labelLegend").innerHTML = `<span class="muted">데이터 없음</span>`;
      return;
    }

    let start = -Math.PI / 2;
    for (const [label, count] of entries) {
      const angle = (count / total) * Math.PI * 2;
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.arc(cx, cy, r, start, start + angle);
      ctx.closePath();
      ctx.fillStyle = LABEL_COLORS[label] || "#64748b";
      ctx.fill();
      start += angle;
    }

    ctx.beginPath();
    ctx.arc(cx, cy, inner, 0, Math.PI * 2);
    ctx.fillStyle = "#111827";
    ctx.fill();

    ctx.fillStyle = "#f1f5f9";
    ctx.font = "bold 16px sans-serif";
    ctx.textAlign = "center";
    ctx.fillText(total.toLocaleString(), cx, cy + 2);
    ctx.fillStyle = "#94a3b8";
    ctx.font = "11px sans-serif";
    ctx.fillText("Flows", cx, cy + 18);

    $("labelLegend").innerHTML = entries
      .map(([label, count]) => {
        const pct = ((count / total) * 100).toFixed(1);
        const color = LABEL_COLORS[label] || "#64748b";
        return `<div class="legend-row">
          <span class="legend-name"><i class="dot" style="background:${color}"></i>${label}</span>
          <strong>${count.toLocaleString()} (${pct}%)</strong>
        </div>`;
      })
      .join("");
  }

  // ---------------------------------------------------------------- 프로토콜 & 심각도 바
  function renderProtocolAndSeverityBars(windows, severityCounts) {
    const protoTotals = { TCP: 0, UDP: 0, ICMP: 0, ARP: 0, 기타: 0 };
    for (const w of windows) {
      protoTotals.TCP += w.tcp_count || 0;
      protoTotals.UDP += w.udp_count || 0;
      protoTotals.ICMP += w.icmp_count || 0;
      protoTotals.ARP += w.arp_count || 0;
      protoTotals.기타 += w.other_count || 0;
    }
    const pSum = Math.max(1, Object.values(protoTotals).reduce((a, b) => a + b, 0));
    const pColors = { TCP: "#3b82f6", UDP: "#10b981", ICMP: "#f59e0b", ARP: "#f43f5e", 기타: "#64748b" };

    $("protocolBars").innerHTML = Object.entries(protoTotals)
      .map(([k, v]) => {
        const pct = Math.round((v / pSum) * 100);
        return `<div class="bar-item">
          <span>${k}</span>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${pColors[k]}"></div></div>
          <span class="bar-val">${v.toLocaleString()}</span>
        </div>`;
      })
      .join("");

    const sevOrder = [
      ["CRITICAL", "#f43f5e"],
      ["HIGH", "#f97316"],
      ["MEDIUM", "#f59e0b"],
      ["LOW", "#38bdf8"]
    ];
    const sSum = Math.max(1, sevOrder.reduce((s, [k]) => s + (severityCounts[k] || 0), 0));
    $("severityBars").innerHTML = sevOrder
      .map(([k, col]) => {
        const v = severityCounts[k] || 0;
        const pct = Math.round((v / sSum) * 100);
        return `<div class="bar-item">
          <span><span class="badge sev-${k}">${k}</span></span>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${col}"></div></div>
          <span class="bar-val">${v.toLocaleString()}</span>
        </div>`;
      })
      .join("");
  }

  // ---------------------------------------------------------------- 상위 공격 IP & 포트
  function renderTopRankings(summary) {
    const ips = summary?.topAttackSourceIps || [];
    const ports = summary?.topTargetedPorts || [];

    $("topSrcIpList").innerHTML = ips.length === 0
      ? `<li class="muted">탐지된 공격 IP 없음</li>`
      : ips.slice(0, 5).map((item) =>
          `<li data-ip="${item.ip}"><span>${item.ip}</span><strong class="badge badge-attack">${item.count}건</strong></li>`
        ).join("");

    $("topDstPortList").innerHTML = ports.length === 0
      ? `<li class="muted">타겟 포트 없음</li>`
      : ports.slice(0, 5).map((item) =>
          `<li><span>Port ${item.port}</span><strong>${item.count}건</strong></li>`
        ).join("");

    document.querySelectorAll("#topSrcIpList li[data-ip]").forEach((li) => {
      li.onclick = () => {
        $("flowSrcIpFilter").value = li.dataset.ip;
        $("flowAttackFilter").value = "true";
        state.flowPage = 0;
        switchMainTab("flowsTab");
        loadFlowsTable();
      };
    });
  }

  // ---------------------------------------------------------------- 탭 1: 이상 탐지 테이블
  async function loadAnomaliesTable() {
    const q = state.anomalySource ? `&source=${encodeURIComponent(state.anomalySource)}` : "";
    const res = await apiGet(`/api/v1/anomalies?limit=100${q}`);
    const rows = res.data || [];
    const tbody = $("anomaliesTbody");

    if (rows.length === 0) {
      tbody.innerHTML = `<tr><td colspan="8" class="muted" style="text-align:center;padding:24px;">기록된 이상·스니핑 탐지 이벤트가 없습니다. 실시간 수집(sim0 등)이나 공격 주입을 실행해 보세요.</td></tr>`;
      return;
    }

    tbody.innerHTML = rows.map((r) => {
      const route = r.src_ip ? `${r.src_ip} → ${r.dst_ip || "?"}${r.dst_port ? ":" + r.dst_port : ""}` : "-";
      const conf = r.confidence != null ? `${(r.confidence * 100).toFixed(1)}%` : "-";
      const sev = r.severity || "MEDIUM";
      return `<tr>
        <td>${r.id ?? "-"}</td>
        <td>${(r.timestamp || "").replace("T", " ").slice(0, 19)}</td>
        <td><span class="badge badge-src">${SOURCE_LABELS[r.source] || r.source}</span></td>
        <td><strong>${r.anomaly_type}</strong></td>
        <td><span class="badge sev-${sev}">${sev}</span></td>
        <td>${route}</td>
        <td>${r.description || ""}</td>
        <td>${conf}</td>
      </tr>`;
    }).join("");
  }

  // ---------------------------------------------------------------- 탭 2: 개별 Flow 테이블
  async function loadFlowsTable() {
    const params = new URLSearchParams({
      page: state.flowPage,
      size: state.flowPageSize
    });
    if ($("flowAttackFilter").value) params.set("onlyAttack", $("flowAttackFilter").value);
    if ($("flowLabelFilter").value) params.set("label", $("flowLabelFilter").value);
    if ($("flowSeverityFilter").value) params.set("severity", $("flowSeverityFilter").value);
    if ($("flowSrcIpFilter").value.trim()) params.set("srcIp", $("flowSrcIpFilter").value.trim());
    if ($("flowDstIpFilter").value.trim()) params.set("dstIp", $("flowDstIpFilter").value.trim());

    const pageData = await apiGet(`/api/v1/results?${params.toString()}`);
    state.lastFlows = pageData.items || [];
    state.flowTotalPages = Math.max(1, pageData.totalPages || 1);
    $("pageInfoText").textContent = `${pageData.page + 1} / ${state.flowTotalPages} (총 ${pageData.totalElements}건)`;
    $("prevPageBtn").disabled = pageData.page <= 0;
    $("nextPageBtn").disabled = pageData.page + 1 >= state.flowTotalPages;

    const tbody = $("flowsTbody");
    if (state.lastFlows.length === 0) {
      tbody.innerHTML = `<tr><td colspan="11" class="muted" style="text-align:center;padding:24px;">조건에 일치하는 Flow 결과가 없습니다.</td></tr>`;
      return;
    }

    tbody.innerHTML = state.lastFlows.map((f, idx) => {
      const verdictBadge = f.isAttack
        ? `<span class="badge badge-attack">ATTACK</span>`
        : `<span class="badge badge-benign">BENIGN</span>`;
      const src = f.srcIp ? `${f.srcIp}${f.srcPort != null ? ":" + f.srcPort : ""}` : "-";
      const dst = f.dstIp ? `${f.dstIp}${f.dstPort != null ? ":" + f.dstPort : ""}` : "-";
      const durMs = f.flowDuration != null ? (f.flowDuration / 1000.0).toFixed(1) : "-";
      const bps = f.flowBytesPerSec != null ? Number(f.flowBytesPerSec).toLocaleString() : "-";
      return `<tr data-row="${idx}">
        <td>${f.index}</td>
        <td>${verdictBadge}</td>
        <td><strong>${f.predictedLabel}</strong></td>
        <td><span class="badge sev-${f.severity}">${f.severity}</span></td>
        <td>${(f.attackProbability * 100).toFixed(1)}%</td>
        <td>${src}</td>
        <td>${dst}</td>
        <td>${f.protocol ?? "-"}</td>
        <td>${durMs}</td>
        <td>${bps}</td>
        <td>${f.timestamp || (f.detectedAt || "").slice(11, 19)}</td>
      </tr>`;
    }).join("");

    tbody.querySelectorAll("tr[data-row]").forEach((tr) => {
      tr.onclick = () => openFlowModal(state.lastFlows[Number(tr.dataset.row)]);
    });
  }

  function openFlowModal(flow) {
    if (!flow) return;
    $("modalTitle").textContent = `Flow #${flow.index} 상세 판별 (${flow.verdict} — ${flow.predictedLabel})`;
    const probs = Object.entries(flow.probabilities || {}).sort((a, b) => b[1] - a[1]);
    const barsHtml = probs.map(([cls, p]) => {
      const pct = (p * 100).toFixed(2);
      const col = LABEL_COLORS[cls] || "#3b82f6";
      return `<div class="bar-item">
        <span>${cls}</span>
        <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${col}"></div></div>
        <span class="bar-val">${pct}%</span>
      </div>`;
    }).join("");

    $("modalBody").innerHTML = `
      <div class="meta-cards">
        <div class="meta-box"><span>출발지</span><strong>${flow.srcIp || "-"}:${flow.srcPort ?? "-"}</strong></div>
        <div class="meta-box"><span>목적지</span><strong>${flow.dstIp || "-"}:${flow.dstPort ?? "-"}</strong></div>
        <div class="meta-box"><span>공격 확률</span><strong>${(flow.attackProbability * 100).toFixed(2)}%</strong></div>
      </div>
      <h4 class="sub-heading">클래스별 Random Forest 예측 확률</h4>
      <div class="bar-list">${barsHtml}</div>
    `;
    $("flowModal").classList.remove("hidden");
  }

  // ---------------------------------------------------------------- 탭 3: 모델 상세 & 배치 다운로드
  async function loadModelDetail() {
    try {
      const m = await apiGet("/api/v1/model");
      const ev = m.evaluation || {};
      $("modelMetaCards").innerHTML = `
        <div class="meta-box"><span>알고리즘</span><strong>${m.algorithm}</strong></div>
        <div class="meta-box"><span>Feature 묶음</span><strong>${m.featureSet} (${m.featureCount}개)</strong></div>
        <div class="meta-box"><span>Accuracy</span><strong>${ev.accuracy != null ? (ev.accuracy * 100).toFixed(2) + "%" : "-"}</strong></div>
        <div class="meta-box"><span>Macro F1</span><strong>${ev.macroF1 != null ? (ev.macroF1 * 100).toFixed(2) + "%" : "-"}</strong></div>
        <div class="meta-box"><span>공격 탐지율 (Recall)</span><strong>${ev.binaryRecall != null ? (ev.binaryRecall * 100).toFixed(2) + "%" : "-"}</strong></div>
        <div class="meta-box"><span>오탐률 (FPR)</span><strong>${ev.falsePositiveRate != null ? (ev.falsePositiveRate * 100).toFixed(3) + "%" : "-"}</strong></div>
      `;
      $("featureSummaryTitle").textContent = `학습에 사용된 Feature 목록 보기 (${(m.features || []).length}개)`;
      $("featureTagList").innerHTML = (m.features || []).map((f) => `<span class="tag">${f}</span>`).join("");
    } catch (e) {
      console.error(e);
    }
  }

  function renderBatchesTable(batches) {
    const tbody = $("batchesTbody");
    if (!batches || batches.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" class="muted" style="text-align:center;padding:18px;">배치 내역 없음</td></tr>`;
      return;
    }
    tbody.innerHTML = batches.map((b) => `
      <tr>
        <td><code>${b.batchId}</code></td>
        <td>${b.sourceName}</td>
        <td>${b.totalFlows.toLocaleString()}</td>
        <td><strong style="color:#fda4af">${b.attackCount.toLocaleString()}</strong> (${(b.attackRatio * 100).toFixed(1)}%)</td>
        <td>${b.processingMillis} ms</td>
        <td><a class="btn btn-secondary btn-sm" href="/api/v1/batches/${encodeURIComponent(b.batchId)}/csv">⬇ CSV</a></td>
      </tr>
    `).join("");
  }

  // ---------------------------------------------------------------- 이벤트 바인딩
  function switchMainTab(tabId) {
    document.querySelectorAll(".main-tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabId));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("hidden", p.id !== tabId));
    if (tabId === "modelTab") loadModelDetail();
  }

  function bindEvents() {
    $("refreshBtn").onclick = () => { refreshAll(); toast("데이터를 갱신했습니다."); };

    $("clearBtn").onclick = async () => {
      if (!confirm("누적된 탐지 결과와 실시간 그래프 이력을 초기화할까요?")) return;
      await apiPostJson("/api/v1/results/clear");
      toast("탐지 이력이 초기화되었습니다.");
      refreshAll();
    };

    // 인터페이스 타입 탭
    document.querySelectorAll("#ifaceTypeTabs .type-tab").forEach((btn) => {
      btn.onclick = () => {
        document.querySelectorAll("#ifaceTypeTabs .type-tab").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.selectedIfaceType = btn.dataset.type;
        renderInterfaceSelect();
      };
    });

    // 실시간 수집 시작 / 중지
    $("startCaptureBtn").onclick = async () => {
      try {
        const iface = $("ifaceSelect").value;
        const promisc = $("promiscCheck").checked;
        await apiPostJson("/capture/start", { interface: iface, promiscuous: promisc });
        toast(`실시간 패킷 수집을 시작했습니다 (${iface})`);
        refreshAll();
      } catch (e) {
        toast(`수집 시작 실패: ${e.message}`);
      }
    };

    $("stopCaptureBtn").onclick = async () => {
      try {
        await apiPostJson("/capture/stop");
        toast("패킷 수집을 중지하고 잔여 Flow 분석을 마감했습니다.");
        refreshAll();
      } catch (e) {
        toast(`중지 실패: ${e.message}`);
      }
    };

    // 파일 업로드 모드 전환
    document.querySelectorAll("#uploadModeTabs .type-tab").forEach((btn) => {
      btn.onclick = () => {
        document.querySelectorAll("#uploadModeTabs .type-tab").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.uploadMode = btn.dataset.mode;

        const isInject = state.uploadMode === "inject";
        $("fileUploadPane").classList.toggle("hidden", isInject);
        $("injectPane").classList.toggle("hidden", !isInject);
        $("compatCheckBtn").classList.toggle("hidden", state.uploadMode !== "csv");

        if (state.uploadMode === "csv") {
          $("fileInputLabel").textContent = "분석할 Flow CSV 파일 선택 (.csv)";
          $("analysisFileInput").accept = ".csv,.gz";
        } else if (state.uploadMode === "pcap") {
          $("fileInputLabel").textContent = "분석할 패킷 캡처 파일 선택 (.pcap)";
          $("analysisFileInput").accept = ".pcap,.pcapng,.cap";
        }
      };
    });

    $("thresholdInput").oninput = (e) => {
      $("thresholdVal").textContent = Number(e.target.value).toFixed(2);
    };

    // CSV 호환성 사전 점검
    $("compatCheckBtn").onclick = async () => {
      const file = $("analysisFileInput").files[0];
      if (!file) return toast("점검할 CSV 파일을 먼저 선택해주세요.");
      const fd = new FormData();
      fd.append("file", file);
      const res = await fetch("/api/v1/compat/check", { method: "POST", body: fd });
      const data = await res.json();
      if (!res.ok) return toast(`점검 오류: ${data.message}`);
      const box = $("uploadResultBox");
      box.classList.remove("hidden");
      box.innerHTML = `<strong>호환성 점검 [${data.compatible ? "PASS ✅" : "주의 ⚠️"}]</strong> — `
        + `모델 Feature ${data.requiredFeatures}개 중 <strong>${data.matchedFeatures}개(${(data.matchRatio * 100).toFixed(1)}%)</strong> 매핑됨 · `
        + `감지된 식별 컬럼: ${(data.detectedIdColumns || []).join(", ") || "없음"}`;
    };

    // CSV / PCAP 탐지 실행
    $("runFileDetectBtn").onclick = async () => {
      const file = $("analysisFileInput").files[0];
      if (!file) return toast("업로드할 파일을 먼저 선택해주세요.");
      const fd = new FormData();
      fd.append("file", file);
      const th = $("thresholdInput").value;
      const url = state.uploadMode === "pcap"
        ? `/api/v1/detect/pcap?threshold=${th}&returnLimit=500`
        : `/api/v1/detect/csv?threshold=${th}&returnLimit=500`;

      $("runFileDetectBtn").disabled = true;
      try {
        const res = await fetch(url, { method: "POST", body: fd });
        const data = await res.json();
        if (!res.ok) throw new Error(data.message || `HTTP ${res.status}`);

        const box = $("uploadResultBox");
        box.classList.remove("hidden");
        if (state.uploadMode === "pcap") {
          const s = data.flowDetection?.summary || { totalFlows: 0, attackCount: 0 };
          box.innerHTML = `<strong>PCAP 분석 완료!</strong> 패킷 <strong>${data.parsedPackets}개</strong> → Flow <strong>${data.assembledFlows}개</strong> 조립 · `
            + `스니핑 규칙 알림 <strong>${(data.sniffingAndRuleAlerts || []).length}건</strong> · ML 공격 탐지 <strong>${s.attackCount}건</strong>`;
        } else {
          box.innerHTML = `<strong>CSV 탐지 완료!</strong> 총 <strong>${data.summary.totalFlows.toLocaleString()}건</strong> 중 `
            + `공격 <strong style="color:#fda4af">${data.summary.attackCount.toLocaleString()}건</strong> 탐지 (${data.processingMillis} ms)`;
        }
        toast("파일 분석이 완료되어 대시보드에 반영되었습니다.");
        refreshAll();
      } catch (e) {
        toast(`분석 실패: ${e.message}`);
      } finally {
        $("runFileDetectBtn").disabled = false;
      }
    };

    // 즉시 공격 프리셋 주입
    document.querySelectorAll(".btn-preset").forEach((btn) => {
      btn.onclick = async () => {
        const preset = btn.dataset.preset;
        const flows = buildPresetFlows(preset);
        try {
          const data = await apiPostJson("/api/v1/detect/flows", {
            sourceName: `ui-preset-${preset.toLowerCase()}`,
            threshold: Number($("thresholdInput").value),
            flows
          });
          const p = data.predictions[0];
          const box = $("uploadResultBox");
          box.classList.remove("hidden");
          box.innerHTML = `<strong>[${preset}] 테스트 전송 결과:</strong> 판정 <strong>${p.verdict}</strong> · `
            + `예측 유형 <strong>${p.predictedLabel}</strong> · 공격 확률 <strong>${(p.attackProbability * 100).toFixed(1)}%</strong> (${flows.length}건 주입)`;
          toast(`${preset} 테스트 트래픽 ${flows.length}건을 전송했습니다.`);
          refreshAll();
        } catch (e) {
          toast(`전송 실패: ${e.message}`);
        }
      };
    });

    // 하단 메인 탭 전환
    document.querySelectorAll(".main-tab").forEach((btn) => {
      btn.onclick = () => switchMainTab(btn.dataset.tab);
    });

    // 이상 탐지 출처 칩 필터
    document.querySelectorAll("#anomaliesTab .chip").forEach((chip) => {
      chip.onclick = () => {
        document.querySelectorAll("#anomaliesTab .chip").forEach((c) => c.classList.remove("active"));
        chip.classList.add("active");
        state.anomalySource = chip.dataset.source;
        loadAnomaliesTable();
      };
    });

    // Flow 검색 / 페이지 이동
    $("applyFlowFilterBtn").onclick = () => { state.flowPage = 0; loadFlowsTable(); };
    $("resetFlowFilterBtn").onclick = () => {
      $("flowAttackFilter").value = "";
      $("flowLabelFilter").value = "";
      $("flowSeverityFilter").value = "";
      $("flowSrcIpFilter").value = "";
      $("flowDstIpFilter").value = "";
      state.flowPage = 0;
      loadFlowsTable();
    };
    $("prevPageBtn").onclick = () => { if (state.flowPage > 0) { state.flowPage--; loadFlowsTable(); } };
    $("nextPageBtn").onclick = () => { if (state.flowPage + 1 < state.flowTotalPages) { state.flowPage++; loadFlowsTable(); } };

    $("reloadModelBtn").onclick = async () => {
      const r = await apiPostJson("/api/v1/model/reload");
      toast(`모델 리로드 완료: ${r.modelVersion}`);
      loadModelDetail();
      refreshAll();
    };

    $("closeModalBtn").onclick = () => $("flowModal").classList.add("hidden");
    $("flowModal").onclick = (e) => { if (e.target.id === "flowModal") $("flowModal").classList.add("hidden"); };
    window.addEventListener("resize", () => renderTrafficLineChart(state.trafficSeries));
  }

  function buildPresetFlows(kind) {
    const profiles = {
      DDoS: {
        src_ip: "203.0.113.88", src_port: 53412, dst_ip: "192.168.10.100", dst_port: 80, Protocol: 6,
        "Flow Duration": 1293792, tot_fwd_pkts: 3, tot_bwd_pkts: 7, totlen_fwd_pkts: 26, totlen_bwd_pkts: 11607,
        fwd_pkt_len_max: 20, fwd_pkt_len_min: 0, fwd_pkt_len_mean: 8.6667, fwd_pkt_len_std: 10.2632,
        bwd_pkt_len_max: 5840, bwd_pkt_len_min: 0, bwd_pkt_len_mean: 1658.1429, bwd_pkt_len_std: 2137.2971,
        flow_byts_s: 8991.3989, flow_pkts_s: 7.7292,
        "Flow IAT Mean": 143754.6667, "Flow IAT Std": 430865.8067, "Flow IAT Max": 1292730, "Flow IAT Min": 2,
        fwd_iat_tot: 747, "Fwd IAT Mean": 373.5, "Fwd IAT Std": 523.9661, "Fwd IAT Max": 744, "Fwd IAT Min": 3,
        bwd_iat_tot: 1293746, "Bwd IAT Mean": 215624.3333, "Bwd IAT Std": 527671.9348, "Bwd IAT Max": 1292730, "Bwd IAT Min": 2,
        "Fwd PSH Flags": 0, fwd_header_len: 72, bwd_header_len: 152, fwd_pkts_s: 2.3188, bwd_pkts_s: 5.4105,
        pkt_len_min: 0, pkt_len_max: 5840, pkt_len_mean: 1057.5455, pkt_len_std: 1853.4375, pkt_len_var: 3435230.673,
        fin_flag_cnt: 0, syn_flag_cnt: 0, rst_flag_cnt: 0, psh_flag_cnt: 1, ack_flag_cnt: 0, urg_flag_cnt: 0,
        down_up_ratio: 2, pkt_size_avg: 1163.3, fwd_seg_size_avg: 8.6667, bwd_seg_size_avg: 1658.1429,
        subflow_fwd_pkts: 3, subflow_fwd_byts: 26, subflow_bwd_pkts: 7, subflow_bwd_byts: 11607,
        init_fwd_win_byts: 8192, init_bwd_win_byts: 229, fwd_act_data_pkts: 2, fwd_seg_size_min: 20,
        "Active Mean": 0, "Active Std": 0, "Active Max": 0, "Active Min": 0,
        "Idle Mean": 0, "Idle Std": 0, "Idle Max": 0, "Idle Min": 0
      },
      PortScan: {
        src_ip: "198.51.100.23", src_port: 49201, dst_ip: "192.168.10.100", dst_port: 3306, Protocol: 6,
        "Flow Duration": 102, tot_fwd_pkts: 1, tot_bwd_pkts: 1, totlen_fwd_pkts: 2, totlen_bwd_pkts: 6,
        fwd_pkt_len_max: 2, fwd_pkt_len_min: 2, fwd_pkt_len_mean: 2, fwd_pkt_len_std: 0,
        bwd_pkt_len_max: 6, bwd_pkt_len_min: 6, bwd_pkt_len_mean: 6, bwd_pkt_len_std: 0,
        flow_byts_s: 78431.3726, flow_pkts_s: 19607.8431,
        "Flow IAT Mean": 102, "Flow IAT Std": 0, "Flow IAT Max": 102, "Flow IAT Min": 102,
        fwd_iat_tot: 0, "Fwd IAT Mean": 0, "Fwd IAT Std": 0, "Fwd IAT Max": 0, "Fwd IAT Min": 0,
        bwd_iat_tot: 0, "Bwd IAT Mean": 0, "Bwd IAT Std": 0, "Bwd IAT Max": 0, "Bwd IAT Min": 0,
        "Fwd PSH Flags": 0, fwd_header_len: 24, bwd_header_len: 20, fwd_pkts_s: 9803.9216, bwd_pkts_s: 9803.9216,
        pkt_len_min: 2, pkt_len_max: 6, pkt_len_mean: 3.3333, pkt_len_std: 2.3094, pkt_len_var: 5.3333,
        fin_flag_cnt: 0, syn_flag_cnt: 0, rst_flag_cnt: 0, psh_flag_cnt: 1, ack_flag_cnt: 0, urg_flag_cnt: 0,
        down_up_ratio: 1, pkt_size_avg: 5, fwd_seg_size_avg: 2, bwd_seg_size_avg: 6,
        subflow_fwd_pkts: 1, subflow_fwd_byts: 2, subflow_bwd_pkts: 1, subflow_bwd_byts: 6,
        init_fwd_win_byts: 1024, init_bwd_win_byts: 0, fwd_act_data_pkts: 0, fwd_seg_size_min: 24,
        "Active Mean": 0, "Active Std": 0, "Active Max": 0, "Active Min": 0,
        "Idle Mean": 0, "Idle Std": 0, "Idle Max": 0, "Idle Min": 0
      },
      DoS: {
        src_ip: "192.0.2.99", src_port: 44120, dst_ip: "192.168.10.100", dst_port: 80, Protocol: 6,
        "Flow Duration": 1878, tot_fwd_pkts: 3, tot_bwd_pkts: 6, totlen_fwd_pkts: 382, totlen_bwd_pkts: 11595,
        fwd_pkt_len_max: 382, fwd_pkt_len_min: 0, fwd_pkt_len_mean: 127.3333, fwd_pkt_len_std: 220.5478,
        bwd_pkt_len_max: 4355, bwd_pkt_len_min: 0, bwd_pkt_len_mean: 1932.5, bwd_pkt_len_std: 2182.4683,
        flow_byts_s: 6377529.286, flow_pkts_s: 4792.3323,
        "Flow IAT Mean": 234.75, "Flow IAT Std": 229.1299, "Flow IAT Max": 577, "Flow IAT Min": 15,
        fwd_iat_tot: 975, "Fwd IAT Mean": 487.5, "Fwd IAT Std": 265.165, "Fwd IAT Max": 675, "Fwd IAT Min": 300,
        bwd_iat_tot: 1780, "Bwd IAT Mean": 356, "Bwd IAT Std": 399.7881, "Bwd IAT Max": 950, "Bwd IAT Min": 15,
        "Fwd PSH Flags": 0, fwd_header_len: 104, bwd_header_len: 200, fwd_pkts_s: 1597.4441, bwd_pkts_s: 3194.8882,
        pkt_len_min: 0, pkt_len_max: 4355, pkt_len_mean: 1197.7, pkt_len_std: 1886.3324, pkt_len_var: 3558249.789,
        fin_flag_cnt: 0, syn_flag_cnt: 0, rst_flag_cnt: 0, psh_flag_cnt: 1, ack_flag_cnt: 0, urg_flag_cnt: 0,
        down_up_ratio: 2, pkt_size_avg: 1330.7778, fwd_seg_size_avg: 127.3333, bwd_seg_size_avg: 1932.5,
        subflow_fwd_pkts: 3, subflow_fwd_byts: 382, subflow_bwd_pkts: 6, subflow_bwd_byts: 11595,
        init_fwd_win_byts: 29200, init_bwd_win_byts: 235, fwd_act_data_pkts: 1, fwd_seg_size_min: 32,
        "Active Mean": 0, "Active Std": 0, "Active Max": 0, "Active Min": 0,
        "Idle Mean": 0, "Idle Std": 0, "Idle Max": 0, "Idle Min": 0
      },
      BruteForce: {
        src_ip: "203.0.113.45", src_port: 39812, dst_ip: "192.168.10.101", dst_port: 21, Protocol: 6,
        "Flow Duration": 3302859, tot_fwd_pkts: 6, tot_bwd_pkts: 6, totlen_fwd_pkts: 36, totlen_bwd_pkts: 76,
        fwd_pkt_len_max: 22, fwd_pkt_len_min: 0, fwd_pkt_len_mean: 6, fwd_pkt_len_std: 9.6333,
        bwd_pkt_len_max: 34, bwd_pkt_len_min: 0, bwd_pkt_len_mean: 12.6667, bwd_pkt_len_std: 14.6788,
        flow_byts_s: 33.91, flow_pkts_s: 3.6332,
        "Flow IAT Mean": 300259.9091, "Flow IAT Std": 977989.9797, "Flow IAT Max": 3248752, "Flow IAT Min": 3,
        fwd_iat_tot: 3302859, "Fwd IAT Mean": 660571.8, "Fwd IAT Std": 1471692.192, "Fwd IAT Max": 3293208, "Fwd IAT Min": 3,
        bwd_iat_tot: 3302056, "Bwd IAT Mean": 660411.2, "Bwd IAT Std": 1447040.35, "Bwd IAT Max": 3248752, "Bwd IAT Min": 3,
        "Fwd PSH Flags": 0, fwd_header_len: 200, bwd_header_len: 200, fwd_pkts_s: 1.8166, bwd_pkts_s: 1.8166,
        pkt_len_min: 0, pkt_len_max: 34, pkt_len_mean: 8.6154, pkt_len_std: 12.0937, pkt_len_var: 146.2564,
        fin_flag_cnt: 0, syn_flag_cnt: 0, rst_flag_cnt: 0, psh_flag_cnt: 1, ack_flag_cnt: 0, urg_flag_cnt: 0,
        down_up_ratio: 1, pkt_size_avg: 9.3333, fwd_seg_size_avg: 6, bwd_seg_size_avg: 12.6667,
        subflow_fwd_pkts: 6, subflow_fwd_byts: 36, subflow_bwd_pkts: 6, subflow_bwd_byts: 76,
        init_fwd_win_byts: 29200, init_bwd_win_byts: 227, fwd_act_data_pkts: 2, fwd_seg_size_min: 32,
        "Active Mean": 0, "Active Std": 0, "Active Max": 0, "Active Min": 0,
        "Idle Mean": 0, "Idle Std": 0, "Idle Max": 0, "Idle Min": 0
      },
      BENIGN: {
        src_ip: "192.168.10.15", src_port: 51822, dst_ip: "192.168.10.100", dst_port: 443, Protocol: 6,
        "Flow Duration": 8439803, tot_fwd_pkts: 26, tot_bwd_pkts: 30, totlen_fwd_pkts: 831, totlen_bwd_pkts: 29479,
        fwd_pkt_len_max: 249, fwd_pkt_len_min: 0, fwd_pkt_len_mean: 31.9615, fwd_pkt_len_std: 63.5116,
        bwd_pkt_len_max: 2864, bwd_pkt_len_min: 0, bwd_pkt_len_mean: 982.6333, bwd_pkt_len_std: 945.5033,
        flow_byts_s: 3591.3161, flow_pkts_s: 6.6352,
        "Flow IAT Mean": 153450.9636, "Flow IAT Std": 847487.6334, "Flow IAT Max": 6000678, "Flow IAT Min": 1,
        fwd_iat_tot: 6426835, "Fwd IAT Mean": 257073.4, "Fwd IAT Std": 1196848.8298, "Fwd IAT Max": 6000922, "Fwd IAT Min": 3,
        bwd_iat_tot: 8389185, "Bwd IAT Mean": 289282.2414, "Bwd IAT Std": 1159789.0551, "Bwd IAT Max": 6000678, "Bwd IAT Min": 1,
        "Fwd PSH Flags": 0, fwd_header_len: 540, bwd_header_len: 612, fwd_pkts_s: 3.0806, bwd_pkts_s: 3.5546,
        pkt_len_min: 0, pkt_len_max: 2864, pkt_len_mean: 531.7544, pkt_len_std: 833.4769, pkt_len_var: 694683.7957,
        fin_flag_cnt: 0, syn_flag_cnt: 0, rst_flag_cnt: 0, psh_flag_cnt: 1, ack_flag_cnt: 0, urg_flag_cnt: 0,
        down_up_ratio: 1, pkt_size_avg: 541.25, fwd_seg_size_avg: 31.9615, bwd_seg_size_avg: 982.6333,
        subflow_fwd_pkts: 26, subflow_fwd_byts: 831, subflow_bwd_pkts: 30, subflow_bwd_byts: 29479,
        init_fwd_win_byts: 29200, init_bwd_win_byts: 70, fwd_act_data_pkts: 25, fwd_seg_size_min: 20,
        "Active Mean": 426053, "Active Std": 0, "Active Max": 426053, "Active Min": 426053,
        "Idle Mean": 6000678, "Idle Std": 0, "Idle Max": 6000678, "Idle Min": 6000678
      }
    };
    const base = profiles[kind] || profiles.BENIGN;
    return [1, 2, 3].map((n) => ({
      ...base,
      src_port: base.src_port + n,
      dst_port: kind === "PortScan" ? 3305 + n : base.dst_port
    }));
  }

  // 초기 실행
  bindEvents();
  loadInterfaces();
  refreshAll();

  setInterval(() => {
    if ($("autoRefreshToggle").checked) {
      refreshAll();
    }
  }, 2000);
})();
