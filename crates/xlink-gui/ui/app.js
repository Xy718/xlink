(() => {
  "use strict";

  const tauriCore = window.__TAURI__ && window.__TAURI__.core;
  const tauriEvent = window.__TAURI__ && window.__TAURI__.event;

  async function invokeCmd(cmd, args = {}) {
    if (!tauriCore || typeof tauriCore.invoke !== "function") {
      throw new Error("Tauri运行时桥接未就绪");
    }
    return tauriCore.invoke(cmd, args);
  }

  //全局前端状态快照
  const appState = {
    version: "0.1.4",
    mode: "stopped",
    daemonPid: null,
    configPath: "",
    cliBinaryPath: "",
    hostOs: "macos",
    networkInventory: {
      physical_candidates: [],
      skipped_virtual_interfaces: [],
      detected_lan_subnets: [],
    },
    config: {
      node: {
        name: null,
        bind_port: 19820,
        bind_interface: null,
        bypass_vpn: true,
        enable_dht: true,
        enable_pkarr_https: true,
        auto_connect: true,
        relay_mode: "disabled",
        relay_url: null,
      },
      security: {
        token: null,
        allow_peers: [],
        allow_subnets: [],
        allow_remote_bind: true,
      },
      socks5: {
        listen: "127.0.0.1:1080",
        default_peer: null,
      },
      update: {
        repo: "Xy718/xlink",
        github_token: null,
        auto_check: true,
      },
      virtual_dns: {
        enabled: false,
        dns_listen: "127.0.0.1:19853",
        ula_prefix: null,
        sync_hosts: true,
        install_system_resolver: true,
      },
      peers: {},
    },
    status: null,
    updateInfo: null,
    selectedUpdateVersion: "",
    updateModalOpen: false,
    prevGhLoginPhase: "idle",
    authFoldAutoOpened: false,
    lastError: null,
    editingPeerAlias: null,
    mappingDirection: "forward",
    logFilter: "all",
    servicePlatform: "macos",
    stopStatusPoll: null,
    stopFastUpdatePoll: null,
    stopBgUpdatePoll: null,
  };

  //单飞与乱序响应屏障协调器，防止弱网或高负载下并发轮询回跳覆盖新状态
  function createPollCoordinator() {
    let latestIssuedSeq = 0;
    let latestSettledBarrier = 0;
    let inFlightPromise = null;

    return {
      invalidateInFlight() {
        latestIssuedSeq += 1;
        latestSettledBarrier = latestIssuedSeq;
        inFlightPromise = null;
        return latestSettledBarrier;
      },
      run(fetcher, onFresh, onError, opts) {
        const force = Boolean(opts && opts.force);
        if (!force && inFlightPromise !== null) {
          return inFlightPromise;
        }
        latestIssuedSeq += 1;
        const reqSeq = latestIssuedSeq;
        if (force) {
          latestSettledBarrier = reqSeq;
        }
        let currentPromise = null;
        currentPromise = (async () => {
          try {
            const data = await fetcher();
            if (reqSeq >= latestSettledBarrier) {
              latestSettledBarrier = reqSeq;
              onFresh(data);
            }
            return data;
          } catch (err) {
            if (reqSeq >= latestSettledBarrier && onError) {
              onError(err);
            }
            return undefined;
          } finally {
            if (inFlightPromise === currentPromise) {
              inFlightPromise = null;
            }
          }
        })();
        inFlightPromise = currentPromise;
        return currentPromise;
      },
    };
  }

  //链式setTimeout串行轮询器，每次请求结束后再等待固定间隔，彻底避免慢请求堆积
  function startSerialPollLoop(tick, intervalMs, opts) {
    let cancelled = false;
    let timerId = null;
    const safeDelay = Math.max(80, intervalMs);

    const scheduleNext = (delay) => {
      if (cancelled) return;
      timerId = setTimeout(async () => {
        timerId = null;
        if (cancelled) return;
        try {
          await tick();
        } catch (_) {}
        scheduleNext(safeDelay);
      }, delay);
    };

    scheduleNext(opts && opts.immediate ? 0 : safeDelay);

    return () => {
      cancelled = true;
      if (timerId !== null) {
        clearTimeout(timerId);
        timerId = null;
      }
    };
  }

  function pipelinePhaseRank(phase) {
    switch (phase) {
      case "downloading":
        return 1;
      case "verifying":
        return 2;
      case "installing":
        return 3;
      case "restarting":
        return 4;
      case "done":
        return 5;
      default:
        return 0;
    }
  }

  function isActiveUpdatePipelinePhase(phase) {
    const r = pipelinePhaseRank(phase);
    return r >= 1 && r <= 4;
  }

  //在线更新状态单调合并，基于state_seq与pipeline_run_id杜绝下载进度条左右回跳
  function mergeMonotonicUpdateStatus(prev, incoming) {
    if (!prev || !incoming) {
      return incoming || prev;
    }
    if (
      typeof prev.state_seq === "number" &&
      prev.state_seq > 0 &&
      typeof incoming.state_seq === "number" &&
      incoming.state_seq > 0 &&
      incoming.state_seq < prev.state_seq
    ) {
      return prev;
    }
    if (
      typeof prev.pipeline_run_id === "number" &&
      prev.pipeline_run_id > 0 &&
      typeof incoming.pipeline_run_id === "number" &&
      incoming.pipeline_run_id > prev.pipeline_run_id
    ) {
      return incoming;
    }

    const prevRank = pipelinePhaseRank(prev.phase);
    const nextRank = pipelinePhaseRank(incoming.phase);
    const samePipelineRun =
      prev.pipeline_run_id && incoming.pipeline_run_id
        ? prev.pipeline_run_id === incoming.pipeline_run_id
        : !prev.target_version ||
          !incoming.target_version ||
          prev.target_version === incoming.target_version;

    if (prevRank >= 1 && prevRank <= 4 && samePipelineRun) {
      if (incoming.phase === "error" || incoming.phase === "done") {
        return incoming;
      }
      if (nextRank === 0) {
        return {
          ...incoming,
          phase: prev.phase,
          target_version: prev.target_version || incoming.target_version,
          pipeline_run_id: prev.pipeline_run_id || incoming.pipeline_run_id,
          state_seq: Math.max(prev.state_seq || 0, incoming.state_seq || 0),
          progress_pct: prev.progress_pct,
          downloaded_bytes: prev.downloaded_bytes,
          total_bytes: prev.total_bytes || incoming.total_bytes,
          message: prev.message,
          error: prev.error,
        };
      }
      if (nextRank < prevRank) {
        return {
          ...incoming,
          phase: prev.phase,
          state_seq: Math.max(prev.state_seq || 0, incoming.state_seq || 0),
          progress_pct: prev.progress_pct,
          downloaded_bytes: prev.downloaded_bytes,
          total_bytes: prev.total_bytes || incoming.total_bytes,
          message: prev.message,
        };
      }
      if (nextRank === prevRank) {
        const regressed =
          incoming.progress_pct < prev.progress_pct ||
          incoming.downloaded_bytes < prev.downloaded_bytes;
        if (regressed) {
          return {
            ...incoming,
            state_seq: Math.max(prev.state_seq || 0, incoming.state_seq || 0),
            progress_pct: Math.max(prev.progress_pct, incoming.progress_pct),
            downloaded_bytes: Math.max(prev.downloaded_bytes, incoming.downloaded_bytes),
            total_bytes: Math.max(prev.total_bytes, incoming.total_bytes),
            message:
              incoming.downloaded_bytes >= prev.downloaded_bytes && incoming.message
                ? incoming.message
                : prev.message,
          };
        }
      }
    }
    return incoming;
  }

  const statusPollCoord = createPollCoordinator();
  const updatePollCoord = createPollCoordinator();

  const $ = (id) => document.getElementById(id);

  function showToast(msg) {
    const box = $("toast-container");
    const item = document.createElement("div");
    item.className = "toast-item";
    item.textContent = msg;
    box.appendChild(item);
    setTimeout(() => {
      item.remove();
    }, 2600);
  }

  async function copyText(text, label) {
    if (!text) {
      showToast(`当前无可复制的${label}`);
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      showToast(`已复制${label}`);
    } catch (_) {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      showToast(`已复制${label}`);
    }
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function shortId(id) {
    if (!id) return "-";
    return id.length > 14 ? `${id.slice(0, 8)}...${id.slice(-4)}` : id;
  }

  function formatTime(ms) {
    const d = new Date(ms);
    const pad = (n) => String(n).padStart(2, "0");
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function formatNatKind(kind) {
    const map = {
      open_or_public: ["公网IPv4", "tag-ok"],
      cone_nat: ["锥型NAT(易直连)", "tag-ok"],
      single_stun_reflexive: ["NAT映射已识别", "tag-ok"],
      symmetric_nat: ["对称型NAT4", "tag-warn"],
      udp_blocked_or_unknown: ["UDP受限或未知", "tag-err"],
    };
    return map[kind] || [kind || "未探测", ""];
  }

  function formatRelayMode(mode) {
    const map = {
      disabled: "仅直连(零中继)",
      public: "公共中继辅助",
      custom: "自定义中继",
    };
    return map[mode] || mode || "仅直连";
  }

  function formatPathBadge(pathKind, connected) {
    if (!connected || pathKind === "IDLE") {
      return `<span class="tag"><span class="status-dot"></span>待连接</span>`;
    }
    if (pathKind === "DIRECT_IPV6") {
      return `<span class="tag tag-ok"><span class="status-dot"></span>直连IPv6</span>`;
    }
    if (pathKind === "DIRECT_IPV4") {
      return `<span class="tag tag-ok"><span class="status-dot"></span>直连IPv4</span>`;
    }
    if (pathKind === "RELAY") {
      return `<span class="tag tag-warn"><span class="status-dot"></span>中继转发</span>`;
    }
    return `<span class="tag"><span class="status-dot"></span>${escapeHtml(pathKind)}</span>`;
  }

  function formatTransportAddr(rawAddr) {
    if (!rawAddr || rawAddr === "-") {
      return { display: "-", full: "", isEmpty: true };
    }
    let clean = String(rawAddr)
      .trim()
      .replace(/^(ip|relay):/i, "")
      .replace(/\.\/$/, "")
      .replace(/\/$/, "");
    const full = clean;
    const display = clean.replace(/^https?:\/\//i, "");
    return { display: display || "-", full, isEmpty: false };
  }

  //切换主导航视图
  function switchMainView(viewName) {
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.classList.toggle("is-active", btn.dataset.view === viewName);
    });
    document.querySelectorAll(".view-panel").forEach((panel) => {
      panel.classList.toggle("is-active", panel.id === `view-${viewName}`);
    });
  }

  //将后端bootstrap完整快照同步至界面
  function applyBootstrapPayload(payload) {
    appState.version = payload.version || payload.status?.version || appState.version;
    appState.mode = payload.mode;
    appState.daemonPid = payload.daemon_pid;
    appState.configPath = payload.config_path;
    appState.cliBinaryPath = payload.cli_binary_path;
    appState.hostOs = payload.host_os || "macos";
    appState.networkInventory = payload.network_inventory || appState.networkInventory;
    appState.config = payload.config;
    appState.status = payload.status;
    appState.lastError = payload.last_error;

    if (payload.update) {
      applyIncomingUpdateStatus(payload.update);
    } else {
      renderVersionIndicators();
    }

    renderTopbarAndBanner();
    renderOverview();
    renderPeersAndMappings();
    renderDiagSelectorsAndLogs();
    populateSettingsForm();
    initServiceGeneratorDefaults();
  }

  //轻量轮询刷新实时链路指标与事件流，不覆盖用户正在编辑的表单
  function applyPollPayload(payload) {
    const modeChanged = appState.mode !== payload.mode;
    appState.version = payload.version || payload.status?.version || appState.version;
    appState.mode = payload.mode;
    appState.daemonPid = payload.daemon_pid;
    appState.status = payload.status;
    appState.networkInventory = payload.network_inventory || appState.networkInventory;
    appState.lastError = payload.last_error;

    renderVersionIndicators();
    renderTopbarAndBanner();
    renderOverview();
    renderVirtualDnsStatusBar();
    renderEventLogTable();
    if (modeChanged) {
      renderPeersAndMappings();
    }
  }

  function renderTopbarAndBanner() {
    const badge = $("mode-badge");
    const btnAttach = $("btn-attach-daemon");
    const btnToggle = $("btn-toggle-engine");
    const btnTicket = $("btn-copy-ticket");

    if (appState.mode === "attached") {
      badge.className = "status-pill pill-ok";
      badge.textContent = appState.daemonPid
        ? `已接管后台服务(PID ${appState.daemonPid})`
        : "已接管后台服务";
      btnAttach.classList.add("hidden");
      btnToggle.textContent = "停止后台服务";
      btnTicket.disabled = !appState.status?.ticket;
    } else if (appState.mode === "embedded") {
      badge.className = "status-pill pill-ok";
      badge.textContent = "内嵌引擎运行中";
      btnAttach.classList.add("hidden");
      btnToggle.textContent = "停止引擎";
      btnTicket.disabled = !appState.status?.ticket;
    } else {
      badge.className = "status-pill pill-warn";
      badge.textContent = "引擎未启动";
      btnAttach.classList.remove("hidden");
      btnToggle.textContent = "启动内嵌引擎";
      btnTicket.disabled = true;
    }

    const errBanner = $("error-banner");
    if (appState.lastError) {
      $("error-banner-text").textContent = appState.lastError;
      errBanner.classList.remove("hidden");
    } else {
      errBanner.classList.add("hidden");
    }
  }

  function renderOverview() {
    const st = appState.status;
    const cfg = appState.config;

    $("ov-node-name").textContent = st?.node_name || cfg.node?.name || "未启动";
    $("ov-node-id").textContent = st ? shortId(st.node_id) : "-";
    $("ov-node-id").title = st?.node_id || "";
    const boundList = st?.bound_addrs || [];
    $("ov-bind-addrs").textContent = boundList.length
      ? boundList[0]
      : `UDP ${cfg.node?.bind_port ?? 19820}`;
    $("ov-bind-addrs").title = boundList.join(", ");

    const nic = st?.physical_nic;
    const inv = appState.networkInventory;
    const nicName = nic?.interface_name || inv.physical_candidates?.[0]?.name || "默认接口";
    $("ov-nic-name").textContent = nicName;
    $("ov-nic-v4").textContent = nic?.ipv4 || inv.physical_candidates?.[0]?.ipv4 || "无";
    $("ov-nic-v6").textContent = nic?.ipv6 || inv.physical_candidates?.[0]?.ipv6 || "无";

    const skipped = nic?.skipped_virtual_interfaces || inv.skipped_virtual_interfaces || [];
    const nicBadge = $("ov-nic-badge");
    if (cfg.node?.bypass_vpn) {
      nicBadge.className = "tag tag-ok";
      nicBadge.textContent = skipped.length ? `已绕过${skipped.length}个虚拟接口` : "物理直绑";
    } else {
      nicBadge.className = "tag";
      nicBadge.textContent = "未开启隔离";
    }

    const chipWrap = $("ov-skipped-nics");
    chipWrap.innerHTML = "";
    skipped.slice(0, 4).forEach((item) => {
      const span = document.createElement("span");
      span.className = "mini-chip";
      span.textContent = `跳过 ${item.split(" ")[0]}`;
      span.title = item;
      chipWrap.appendChild(span);
    });

    const nat = st?.nat_profile;
    const [natLabel, natClass] = formatNatKind(nat?.nat_kind);
    const natBadge = $("ov-nat-badge");
    natBadge.className = `tag ${natClass}`;
    natBadge.textContent = natLabel;
    $("ov-nat-ext").textContent = nat?.external_v4 || (nic?.ipv6 ? "IPv6公网直通" : "暂无外网映射");
    $("ov-nat-kind").textContent = natLabel;
    $("ov-relay-mode").textContent = formatRelayMode(cfg.node?.relay_mode);

    const s5Addr = st?.socks5_listen || cfg.socks5?.listen || "已关闭";
    $("ov-socks5-addr").textContent = s5Addr;

    const vd = st?.virtual_dns;
    const vdnsBadge = $("ov-vdns-badge");
    if (vdnsBadge) {
      if (vd?.active) {
        vdnsBadge.className = "tag tag-ok";
        vdnsBadge.textContent = `原生直通 (${vd.interface_name || "IPv6"})`;
        vdnsBadge.title = `纯IPv6 ULA子网 ${vd.ula_subnet || ""}，任意软件可直接访问 <别名>.xlink:端口`;
      } else if (vd?.enabled && vd?.privilege_required) {
        vdnsBadge.className = "tag tag-warn";
        vdnsBadge.textContent = "待授权直通";
        vdnsBadge.title = "请在服务与设置页点击授权启用直通，当前仍可通过网关访问";
      } else {
        vdnsBadge.className = "tag";
        vdnsBadge.textContent = "*.xlink 网关";
        vdnsBadge.title = "通过上方本地SOCKS5/HTTP网关访问 <别名>.xlink，或在设置中开启系统原生直通";
      }
    }

    const ulaByAlias = new Map();
    if (vd?.peer_mappings) {
      vd.peer_mappings.forEach((m) => ulaByAlias.set(m.alias, m.ula_ipv6));
    }

    const totalMappings = countTotalConfigMappings(cfg);
    $("btn-goto-mappings").textContent = `${totalMappings}条映射`;

    //渲染对等节点实时状态表
    const peersList = buildMergedPeerRows(cfg, st);
    const emptyEl = $("ov-peers-empty");
    const tableWrap = $("ov-peers-table-wrap");
    const tbody = $("ov-peers-tbody");

    if (peersList.length === 0) {
      emptyEl.classList.remove("hidden");
      tableWrap.classList.add("hidden");
      tbody.innerHTML = "";
      return;
    }

    emptyEl.classList.add("hidden");
    tableWrap.classList.remove("hidden");
    tbody.innerHTML = peersList
      .map((p) => {
        const domain = `${p.alias}.xlink`;
        const ulaIp = ulaByAlias.get(p.alias.toLowerCase());
        const domainTitle = ulaIp
          ? `点击复制虚拟域名 (原生IPv6 ULA: ${ulaIp})`
          : "点击复制虚拟域名";
        const addrInfo = formatTransportAddr(p.selected_addr);
        const addrHtml = addrInfo.isEmpty
          ? `<span class="addr-code addr-muted">-</span>`
          : `<code class="addr-code" title="${escapeHtml(addrInfo.full)}">${escapeHtml(addrInfo.display)}</code>`;
        const rttHtml =
          p.rtt_ms != null
            ? `<span class="metric-inline"><span class="metric-num">${p.rtt_ms.toFixed(1)}</span><span class="metric-unit">ms</span></span>`
            : `<span class="addr-muted">-</span>`;
        const mtuHtml =
          p.max_datagram_mtu != null
            ? `<span class="metric-inline"><span class="metric-num">${p.max_datagram_mtu}</span><span class="metric-unit">B</span></span>`
            : `<span class="addr-muted">-</span>`;
        const rateHtml = p.connected
          ? `<span class="rate-inline"><span class="rate-dir">↑</span><span class="metric-num">${p.tx_mbps.toFixed(2)}</span><span class="rate-sep">/</span><span class="rate-dir">↓</span><span class="metric-num">${p.rx_mbps.toFixed(2)}</span><span class="metric-unit">Mbps</span></span>`
          : `<span class="addr-muted">-</span>`;
        return `
          <tr>
            <td>
              <div class="peer-cell">
                <strong class="peer-alias">${escapeHtml(p.alias)}</strong>
                <span class="peer-subid" title="${escapeHtml(p.peer_id)}">${escapeHtml(shortId(p.peer_id))}</span>
              </div>
            </td>
            <td>
              <button type="button" class="domain-chip" data-copy-domain="${escapeHtml(domain)}" title="${escapeHtml(domainTitle)}">${escapeHtml(domain)}</button>
            </td>
            <td>${formatPathBadge(p.path_kind, p.connected)}</td>
            <td>${addrHtml}</td>
            <td>${rttHtml}</td>
            <td>${mtuHtml}</td>
            <td>${rateHtml}</td>
            <td class="col-right">
              <div class="inline-actions" style="justify-content:flex-end">
                <button type="button" class="btn btn-secondary btn-xs" data-quick-ping="${escapeHtml(p.alias)}">测延迟</button>
                <button type="button" class="btn btn-secondary btn-xs" data-quick-bench="${escapeHtml(p.alias)}">跑带宽</button>
              </div>
            </td>
          </tr>
        `;
      })
      .join("");
  }

  function buildMergedPeerRows(cfg, st) {
    const liveByAlias = new Map();
    if (st?.peers) {
      st.peers.forEach((p) => liveByAlias.set(p.alias, p));
    }
    const rows = [];
    const seen = new Set();
    Object.entries(cfg.peers || {}).forEach(([alias, pcfg]) => {
      seen.add(alias);
      const live = liveByAlias.get(alias);
      if (live) {
        rows.push(live);
      } else {
        rows.push({
          alias,
          peer_id: pcfg.id || (pcfg.ticket ? "凭证节点" : "-"),
          connected: false,
          path_kind: "IDLE",
          selected_addr: null,
          rtt_ms: null,
          max_datagram_mtu: null,
          tx_mbps: 0,
          rx_mbps: 0,
        });
      }
    });
    if (st?.peers) {
      st.peers.forEach((p) => {
        if (!seen.has(p.alias)) {
          rows.push(p);
        }
      });
    }
    return rows;
  }

  function countTotalConfigMappings(cfg) {
    let n = 0;
    Object.values(cfg.peers || {}).forEach((p) => {
      n += (p.forwards?.length || 0) + (p.reverse_forwards?.length || 0);
    });
    return n;
  }

  function renderPeersAndMappings() {
    const peersObj = appState.config.peers || {};
    const entries = Object.entries(peersObj);
    $("peer-count-badge").textContent = String(entries.length);

    const bookEl = $("peer-book-list");
    if (entries.length === 0) {
      bookEl.innerHTML = `<div class="empty-box"><p class="empty-title">尚未添加对等节点，请在右侧填写别名与连接凭证</p></div>`;
    } else {
      bookEl.innerHTML = entries
        .map(([alias, pcfg]) => {
          const idSource = pcfg.ticket ? "xlk1连接凭证" : shortId(pcfg.id || "");
          const routeCount = pcfg.routes?.length || 0;
          const fwdCount = (pcfg.forwards?.length || 0) + (pcfg.reverse_forwards?.length || 0);
          return `
            <div class="list-row-card">
              <div class="list-row-meta">
                <div class="list-row-title">
                  <span>${escapeHtml(alias)}</span>
                  <span class="tag">${escapeHtml(alias)}.xlink</span>
                </div>
                <div class="list-row-sub">${escapeHtml(idSource)} | 子网路由${routeCount}条 | 端口映射${fwdCount}条</div>
              </div>
              <div class="inline-actions">
                <button type="button" class="btn btn-secondary btn-xs" data-edit-peer="${escapeHtml(alias)}">编辑</button>
                <button type="button" class="btn btn-danger-outline btn-xs" data-del-peer="${escapeHtml(alias)}">删除</button>
              </div>
            </div>
          `;
        })
        .join("");
    }

    //同步映射表单中的目标节点下拉框
    const mapSelect = $("select-map-peer");
    const prevVal = mapSelect.value;
    mapSelect.innerHTML = entries.length
      ? entries
          .map(([alias]) => `<option value="${escapeHtml(alias)}">${escapeHtml(alias)}</option>`)
          .join("")
      : `<option value="">请先添加对等节点</option>`;
    if (prevVal && peersObj[prevVal]) {
      mapSelect.value = prevVal;
    }

    //汇总所有节点的正反向映射规则
    const allMappings = [];
    entries.forEach(([alias, pcfg]) => {
      (pcfg.forwards || []).forEach((spec, idx) => {
        allMappings.push({ alias, dir: "forward", idx, spec });
      });
      (pcfg.reverse_forwards || []).forEach((spec, idx) => {
        allMappings.push({ alias, dir: "reverse", idx, spec });
      });
    });

    $("mapping-count-badge").textContent = String(allMappings.length);
    const mapListEl = $("mapping-list");
    if (allMappings.length === 0) {
      mapListEl.innerHTML = `<div class="empty-box"><p class="empty-title">暂无静态端口映射规则</p></div>`;
    } else {
      mapListEl.innerHTML = allMappings
        .map((m) => {
          const dirTag =
            m.dir === "forward"
              ? `<span class="tag tag-ok">正向 -L</span>`
              : `<span class="tag tag-warn">反向 -R</span>`;
          return `
            <div class="list-row-card">
              <div class="list-row-meta">
                <div class="list-row-title">
                  ${dirTag}
                  <span>[${escapeHtml(m.alias)}]</span>
                </div>
                <div class="list-row-sub">${escapeHtml(m.spec)}</div>
              </div>
              <div class="inline-actions">
                <button type="button" class="btn btn-danger-outline btn-xs"
                  data-del-map-peer="${escapeHtml(m.alias)}"
                  data-del-map-dir="${m.dir}"
                  data-del-map-idx="${m.idx}">删除</button>
              </div>
            </div>
          `;
        })
        .join("");
    }
  }

  function renderDiagSelectorsAndLogs() {
    const sel = $("select-diag-peer");
    const prev = sel.value;
    const aliases = Object.keys(appState.config.peers || {});
    const opts = aliases.map(
      (a) => `<option value="${escapeHtml(a)}">节点: ${escapeHtml(a)}</option>`
    );
    opts.push(`<option value="__adhoc__">临时输入NodeId或凭证...</option>`);
    sel.innerHTML = opts.join("");
    if (prev && (aliases.includes(prev) || prev === "__adhoc__")) {
      sel.value = prev;
    } else if (aliases.length > 0) {
      sel.value = aliases[0];
    } else {
      sel.value = "__adhoc__";
    }
    $("input-diag-adhoc").classList.toggle("hidden", sel.value !== "__adhoc__");
    renderEventLogTable();
  }

  function renderEventLogTable() {
    const tbody = $("diag-events-tbody");
    const events = (appState.status?.recent_events || []).slice().reverse();
    const filtered =
      appState.logFilter === "warn"
        ? events.filter((e) => e.level !== "info")
        : events;

    if (filtered.length === 0) {
      tbody.innerHTML = `<tr><td colspan="4" style="text-align:center;color:var(--text-muted);padding:20px">暂无匹配的运行事件</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .map((ev) => {
        const lvlClass =
          ev.level === "error"
            ? "tag-err"
            : ev.level === "warn"
            ? "tag-warn"
            : "tag-ok";
        return `
          <tr>
            <td><code>${formatTime(ev.timestamp_ms)}</code></td>
            <td><span class="tag ${lvlClass}">${escapeHtml(ev.level.toUpperCase())}</span></td>
            <td><code>${escapeHtml(ev.category)}</code></td>
            <td class="cell-wrap">${escapeHtml(ev.message)}</td>
          </tr>
        `;
      })
      .join("");
  }

  function populateSettingsForm() {
    const cfg = appState.config;
    $("set-node-name").value = cfg.node?.name || "";
    $("set-bind-port").value = cfg.node?.bind_port ?? 19820;
    $("set-bypass-vpn").checked = cfg.node?.bypass_vpn !== false;
    $("set-auto-connect").checked = cfg.node?.auto_connect !== false;
    $("set-virtual-dns").checked = Boolean(cfg.virtual_dns?.enabled);
    $("set-auto-update").checked = cfg.update?.auto_check !== false;
    $("set-enable-dht").checked = cfg.node?.enable_dht !== false;
    $("set-enable-pkarr").checked = cfg.node?.enable_pkarr_https !== false;
    $("set-socks5-listen").value = cfg.socks5?.listen || "";
    $("set-relay-url").value = cfg.node?.relay_url || "";
    $("set-auth-token").value = cfg.security?.token || "";
    $("set-allow-subnets").value = (cfg.security?.allow_subnets || []).join(", ");
    $("set-allow-peers").value = (cfg.security?.allow_peers || []).join(", ");
    $("settings-config-path").textContent = appState.configPath;
    $("settings-config-path").title = appState.configPath;

    //填充真实检测到的物理网卡候选下拉框
    const nicSelect = $("set-bind-nic");
    const currentNic = cfg.node?.bind_interface || "";
    const candidates = appState.networkInventory?.physical_candidates || [];
    let nicHtml = `<option value="">自动优选物理网卡</option>`;
    candidates.forEach((c) => {
      const desc = [c.ipv4, c.ipv6 ? "IPv6" : null].filter(Boolean).join(", ");
      nicHtml += `<option value="${escapeHtml(c.name)}">${escapeHtml(c.name)}${desc ? ` (${escapeHtml(desc)})` : ""}</option>`;
    });
    if (currentNic && !candidates.some((c) => c.name === currentNic)) {
      nicHtml += `<option value="${escapeHtml(currentNic)}">${escapeHtml(currentNic)}</option>`;
    }
    nicSelect.innerHTML = nicHtml;
    nicSelect.value = currentNic;

    //填充基于当前真实局域网环境的网段芯片
    const subnetBox = $("detected-subnet-chips");
    const detectedSubnets = appState.networkInventory?.detected_lan_subnets || [];
    if (detectedSubnets.length > 0) {
      subnetBox.innerHTML =
        `<span class="preset-caption">本机已识别局域网段:</span>` +
        detectedSubnets
          .map(
            (cidr) =>
              `<button type="button" class="chip-btn" data-allow-subnet-chip="${escapeHtml(cidr)}">+ ${escapeHtml(cidr)}</button>`
          )
          .join("");
    } else {
      subnetBox.innerHTML = "";
    }

    setRelaySegmentUI(cfg.node?.relay_mode || "disabled");
    renderVersionIndicators();
    renderVirtualDnsStatusBar();
  }

  function renderVirtualDnsStatusBar() {
    const bar = $("vdns-status-bar");
    if (!bar) return;
    const toggleChecked = Boolean($("set-virtual-dns")?.checked);
    const cfgEnabled = Boolean(appState.config?.virtual_dns?.enabled);
    const vd = appState.status?.virtual_dns;

    if (!toggleChecked && !cfgEnabled && !vd?.enabled) {
      bar.classList.add("hidden");
      return;
    }
    bar.classList.remove("hidden");

    const tag = $("vdns-state-tag");
    const ifaceCode = $("vdns-iface-code");
    const detailLine = $("vdns-detail-line");
    const elevateBtn = $("btn-elevate-vdns");

    if (vd?.active) {
      tag.className = "tag tag-ok";
      tag.textContent = "已生效(零IPv4占用)";
      if (vd.interface_name) {
        ifaceCode.textContent = vd.interface_name;
        ifaceCode.classList.remove("hidden");
      } else {
        ifaceCode.classList.add("hidden");
      }
      detailLine.className = "field-feedback is-ok";
      detailLine.textContent = `RFC 4193子网 ${vd.ula_subnet || "-"}，本地DNS ${vd.dns_listen || "-"}，全系统可直接访问 <别名>.xlink:任意端口`;
      elevateBtn.classList.add("hidden");
    } else if (vd?.enabled && vd?.privilege_required) {
      tag.className = "tag tag-warn";
      tag.textContent = "待管理员授权";
      ifaceCode.classList.add("hidden");
      detailLine.className = "field-feedback";
      detailLine.textContent = `已预分配纯IPv6子网 ${vd.ula_subnet || "fd00::/64"}，授权启动系统守护服务后即可创建虚拟网卡`;
      elevateBtn.classList.remove("hidden");
    } else if (vd?.enabled && vd?.error) {
      tag.className = "tag tag-err";
      tag.textContent = "未就绪";
      ifaceCode.classList.add("hidden");
      detailLine.className = "field-feedback is-err";
      detailLine.textContent = vd.error;
      elevateBtn.classList.add("hidden");
    } else {
      tag.className = "tag";
      tag.textContent = "保存后生效";
      ifaceCode.classList.add("hidden");
      detailLine.className = "field-feedback";
      detailLine.textContent = "点击右下角保存并热重载；若当前非管理员进程，可直接点击右侧一键授权启用";
      elevateBtn.classList.remove("hidden");
    }
  }

  function normalizeVer(raw) {
    return String(raw || "")
      .trim()
      .replace(/^v/i, "");
  }

  function parseSemver(raw) {
    const m = normalizeVer(raw).match(/^(\d+)\.(\d+)\.(\d+)$/);
    if (!m) return null;
    return [Number(m[1]), Number(m[2]), Number(m[3])];
  }

  function compareSemver(a, b) {
    if (!a || !b) return 0;
    for (let i = 0; i < 3; i += 1) {
      if (a[i] !== b[i]) return a[i] > b[i] ? 1 : -1;
    }
    return 0;
  }

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (!n || n <= 0) return "";
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  }

  //将Release Notes中的Markdown标题、列表、行内代码与加粗安全转为HTML，杜绝界面裸露**标记
  function formatInlineMarkdown(escapedLine) {
    return escapedLine
      .replace(/`([^`]+)`/g, "<code>$1</code>")
      .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  }

  function renderMarkdownNotes(rawMd) {
    const text = String(rawMd || "").trim();
    if (!text) {
      return `<p style="color:var(--text-muted)">该版本未提供额外说明</p>`;
    }
    const lines = text.split(/\r?\n/);
    const out = [];
    let inList = false;
    const closeList = () => {
      if (inList) {
        out.push("</ul>");
        inList = false;
      }
    };

    lines.forEach((rawLine) => {
      const line = rawLine.trim();
      if (!line || /^---+$/.test(line)) {
        closeList();
        return;
      }
      const headingMatch = line.match(/^#{1,4}\s+(.+)$/);
      if (headingMatch) {
        closeList();
        out.push(`<h4>${formatInlineMarkdown(escapeHtml(headingMatch[1]))}</h4>`);
        return;
      }
      const listMatch = line.match(/^[-*]\s+(.+)$/);
      if (listMatch) {
        if (!inList) {
          out.push("<ul>");
          inList = true;
        }
        out.push(`<li>${formatInlineMarkdown(escapeHtml(listMatch[1]))}</li>`);
        return;
      }
      closeList();
      out.push(`<p>${formatInlineMarkdown(escapeHtml(line))}</p>`);
    });
    closeList();
    return out.join("");
  }

  //接收后端UpdateStatus并执行单调收敛、授权完成自动复检与高频轮询启停
  function applyIncomingUpdateStatus(incoming) {
    if (!incoming) return;
    const prevLogin = appState.prevGhLoginPhase;
    const merged = mergeMonotonicUpdateStatus(appState.updateInfo, incoming);
    appState.updateInfo = merged;
    appState.prevGhLoginPhase = merged.gh_login_phase || "idle";

    if (merged.current_version) {
      appState.version = normalizeVer(merged.current_version);
    }

    const releases = merged.releases || [];
    if (isActiveUpdatePipelinePhase(merged.phase) && merged.target_version) {
      appState.selectedUpdateVersion = normalizeVer(merged.target_version);
    } else if (releases.length > 0) {
      const stillExists = releases.some(
        (r) => normalizeVer(r.version) === normalizeVer(appState.selectedUpdateVersion)
      );
      if (!stillExists) {
        const defaultTarget =
          merged.has_update && merged.latest_version
            ? normalizeVer(merged.latest_version)
            : normalizeVer(releases[0].version);
        appState.selectedUpdateVersion = defaultTarget;
      }
    } else {
      appState.selectedUpdateVersion = "";
    }

    if (
      (prevLogin === "starting" || prevLogin === "waiting_browser") &&
      merged.gh_login_phase === "succeeded"
    ) {
      showToast("GitHub浏览器授权已完成，正在同步新版本列表");
      triggerUpdateCheck({});
    }

    renderVersionIndicators();
    if (appState.updateModalOpen) {
      renderUpdateModal();
    }
    syncFastUpdatePolling();
  }

  function shouldRunFastUpdatePoll() {
    const u = appState.updateInfo;
    if (appState.updateModalOpen) return true;
    if (!u) return false;
    if (isActiveUpdatePipelinePhase(u.phase) || u.phase === "checking") return true;
    if (u.gh_login_phase === "starting" || u.gh_login_phase === "waiting_browser") return true;
    return false;
  }

  function syncFastUpdatePolling() {
    const wantFast = shouldRunFastUpdatePoll();
    if (wantFast && !appState.stopFastUpdatePoll) {
      appState.stopFastUpdatePoll = startSerialPollLoop(async () => {
        await updatePollCoord.run(
          () => invokeCmd("gui_update_status"),
          (st) => applyIncomingUpdateStatus(st)
        );
      }, 400);
    } else if (!wantFast && appState.stopFastUpdatePoll) {
      appState.stopFastUpdatePoll();
      appState.stopFastUpdatePoll = null;
    }
  }

  function renderVersionIndicators() {
    const ver = normalizeVer(appState.updateInfo?.current_version || appState.version || "0.1.4");
    const hasUpd = Boolean(appState.updateInfo?.has_update);
    const latest = normalizeVer(appState.updateInfo?.latest_version || "");

    const topBtn = $("btn-open-update");
    if (topBtn) {
      topBtn.classList.toggle("has-update", hasUpd);
      topBtn.textContent = hasUpd ? `v${ver} ↑` : `v${ver}`;
      topBtn.title = hasUpd && latest ? `发现新版本v${latest}，点击打开更新面板` : "查看版本与检查更新";
    }

    const setVer = $("set-current-version");
    if (setVer) {
      setVer.textContent = `v${ver}`;
    }

    const setHint = $("set-update-hint");
    if (setHint) {
      if (hasUpd && latest) {
        setHint.textContent = `可升级至v${latest}`;
        setHint.className = "tag tag-ok";
      } else {
        setHint.className = "tag hidden";
      }
    }
  }

  function renderUpdateModal() {
    const u = appState.updateInfo || {
      current_version: appState.version || "0.1.4",
      latest_version: "",
      target_version: "",
      has_update: false,
      behind_count: 0,
      releases: [],
      repo: appState.config?.update?.repo || "Xy718/xlink",
      auth_source: "none",
      has_custom_token: false,
      gh_installed: false,
      gh_login_phase: "idle",
      gh_user_code: "",
      gh_verification_url: "",
      gh_login_error: "",
      phase: "idle",
      progress_pct: 0,
      downloaded_bytes: 0,
      total_bytes: 0,
      message: "",
      last_checked_at: "",
      error: "",
    };

    const curVer = normalizeVer(u.current_version || appState.version || "0.1.2");
    const curSem = parseSemver(curVer);
    const repo = u.repo || appState.config?.update?.repo || "Xy718/xlink";
    $("btn-update-open-repo").textContent = `${repo} ↗`;

    $("upd-cur-ver").textContent = `v${curVer}`;

    const releases = u.releases || [];
    const selRow = $("upd-target-selector-row");
    const selEl = $("select-update-version");
    const pipelineBusy = isActiveUpdatePipelinePhase(u.phase);
    const checkingBusy = u.phase === "checking";

    if (releases.length > 0) {
      selRow.classList.remove("hidden");
      selEl.innerHTML = releases
        .map((r) => {
          const v = normalizeVer(r.version);
          let tagText = "";
          if (r.is_latest && r.relation === "newer") {
            tagText = " (最新可升级)";
          } else if (r.relation === "newer") {
            tagText = " (可升级)";
          } else if (r.relation === "current") {
            tagText = " (当前运行版本)";
          } else {
            tagText = " (历史版本)";
          }
          const datePart = r.published_at ? ` [${r.published_at}]` : "";
          return `<option value="${escapeHtml(v)}">v${escapeHtml(v)}${escapeHtml(tagText)}${escapeHtml(datePart)}</option>`;
        })
        .join("");
      if (
        appState.selectedUpdateVersion &&
        releases.some((r) => normalizeVer(r.version) === normalizeVer(appState.selectedUpdateVersion))
      ) {
        selEl.value = normalizeVer(appState.selectedUpdateVersion);
      } else {
        appState.selectedUpdateVersion = normalizeVer(releases[0].version);
        selEl.value = appState.selectedUpdateVersion;
      }
      selEl.disabled = pipelineBusy || checkingBusy;
    } else {
      selRow.classList.add("hidden");
      selEl.innerHTML = "";
    }

    const selectedEntry =
      releases.find((r) => normalizeVer(r.version) === normalizeVer(appState.selectedUpdateVersion)) ||
      null;

    //顶部当前版本与目标版本对比胶囊
    const arrowEl = $("upd-arrow");
    const targetEl = $("upd-target-ver");
    const behindTag = $("upd-behind-tag");

    if (selectedEntry && selectedEntry.relation !== "current") {
      arrowEl.classList.remove("hidden");
      targetEl.classList.remove("hidden");
      targetEl.textContent = `v${normalizeVer(selectedEntry.version)}`;
      targetEl.className =
        selectedEntry.relation === "newer"
          ? "ver-pill ver-pill-new"
          : "ver-pill ver-pill-old";
    } else {
      arrowEl.classList.add("hidden");
      targetEl.classList.add("hidden");
    }

    if (u.has_update && u.behind_count > 0) {
      behindTag.className = "tag tag-ok";
      behindTag.textContent = `落后${u.behind_count}个正式版`;
    } else if (selectedEntry && selectedEntry.relation === "older") {
      behindTag.className = "tag tag-warn";
      behindTag.textContent = "历史版本回退";
    } else if (u.last_checked_at && !u.error) {
      behindTag.className = "tag";
      behindTag.textContent = "已是最新";
    } else {
      behindTag.className = "tag hidden";
    }

    //状态摘要副文案
    const subEl = $("upd-summary-sub");
    if (checkingBusy) {
      subEl.className = "field-feedback";
      subEl.textContent = u.message || "正在连接GitHub检查正式版发布记录...";
    } else if (u.has_update && u.latest_version) {
      const checkStamp = u.last_checked_at ? ` (检查于${u.last_checked_at})` : "";
      subEl.className = "field-feedback is-ok";
      subEl.textContent = `发现新版本v${normalizeVer(u.latest_version)}${checkStamp}`;
    } else if (u.last_checked_at && !u.error) {
      subEl.className = "field-feedback";
      subEl.textContent = `当前已是最新正式版 (上次检查 ${u.last_checked_at})`;
    } else if (u.error) {
      subEl.className = "field-feedback is-err";
      subEl.textContent = "检查或更新遇到问题，请查看下方提示";
    } else {
      subEl.className = "field-feedback";
      subEl.textContent = "点击右侧检查更新获取GitHub Releases版本列表";
    }

    const checkBtn = $("btn-check-update");
    checkBtn.disabled = checkingBusy || pipelineBusy;
    checkBtn.textContent = checkingBusy ? "检查中..." : "检查更新";

    //下载校验安装单调进度卡
    const progBox = $("upd-progress-box");
    if (pipelineBusy || u.phase === "done") {
      progBox.classList.remove("hidden");
      const pct = Math.max(3, Math.min(100, Number(u.progress_pct || 0)));
      let detailMsg = u.message || "正在执行自动更新...";
      if (u.phase === "downloading" && u.total_bytes > 0) {
        detailMsg = `${detailMsg} (${formatBytes(u.downloaded_bytes)} / ${formatBytes(u.total_bytes)})`;
      }
      $("upd-progress-msg").textContent = detailMsg;
      $("upd-progress-pct").textContent = `${pct}%`;
      $("upd-progress-fill").style.width = `${pct}%`;
    } else {
      progBox.classList.add("hidden");
    }

    //错误卡片
    const errBox = $("upd-error-box");
    const combinedErr = u.error || u.gh_login_error || "";
    if (combinedErr) {
      errBox.textContent = combinedErr;
      errBox.classList.remove("hidden");
    } else {
      errBox.textContent = "";
      errBox.classList.add("hidden");
    }

    //GitHub更新源鉴权状态折叠面板
    const authBadge = $("upd-auth-badge");
    const authMap = {
      gh_cli: ["GitHub CLI已授权", "tag tag-ok"],
      custom_token: ["已配置访问令牌", "tag tag-ok"],
      env_token: ["环境变量令牌", "tag tag-ok"],
      public: ["公开匿名访问", "tag"],
      none: ["未配置凭证", "tag tag-warn"],
    };
    const [authLabel, authCls] = authMap[u.auth_source] || ["未配置凭证", "tag tag-warn"];
    authBadge.className = authCls;
    authBadge.textContent = authLabel;

    const authFold = $("upd-auth-fold");
    if (
      !appState.authFoldAutoOpened &&
      combinedErr &&
      (u.auth_source === "none" || u.auth_source === "public" || combinedErr.includes("401") || combinedErr.includes("404"))
    ) {
      authFold.open = true;
      appState.authFoldAutoOpened = true;
    }

    const ghCliRow = $("upd-gh-cli-row");
    const ghDeviceBox = $("upd-gh-device-box");
    const ghWebBtn = $("btn-gh-web-login");
    if (u.gh_login_phase === "waiting_browser" && u.gh_user_code) {
      ghCliRow.classList.add("hidden");
      ghDeviceBox.classList.remove("hidden");
      $("upd-gh-user-code").textContent = u.gh_user_code;
      authFold.open = true;
    } else {
      ghDeviceBox.classList.add("hidden");
      if (u.gh_installed) {
        ghCliRow.classList.remove("hidden");
        ghWebBtn.disabled = u.gh_login_phase === "starting" || pipelineBusy;
        ghWebBtn.textContent =
          u.gh_login_phase === "starting"
            ? "获取授权码中..."
            : u.auth_source === "gh_cli"
            ? "重新浏览器授权"
            : "浏览器授权登录";
      } else {
        ghCliRow.classList.add("hidden");
      }
    }

    $("btn-clear-upd-token").classList.toggle("hidden", !u.has_custom_token);
    if (u.has_custom_token && !$("input-upd-gh-token").value) {
      $("input-upd-gh-token").placeholder = "已保存访问令牌(输入新值可覆盖)";
    } else if (!u.has_custom_token) {
      $("input-upd-gh-token").placeholder = "ghp_... 或 github_pat_...";
    }

    //多版本累计增量Release Notes
    const notesWrap = $("upd-notes-section");
    const notesList = $("upd-notes-list");
    if (selectedEntry) {
      notesWrap.classList.remove("hidden");
      const sizeStr = formatBytes(selectedEntry.asset_size);
      $("upd-asset-label").textContent = selectedEntry.asset_name
        ? `${selectedEntry.asset_name}${sizeStr ? ` (${sizeStr})` : ""}`
        : "";

      const selSem = parseSemver(selectedEntry.version);
      let blocks = [selectedEntry];
      if (selectedEntry.relation === "newer" && curSem && selSem) {
        const delta = releases.filter((r) => {
          const rs = parseSemver(r.version);
          return rs && compareSemver(rs, curSem) > 0 && compareSemver(rs, selSem) <= 0;
        });
        if (delta.length > 0) {
          blocks = delta;
        }
      }

      $("upd-notes-title").textContent =
        blocks.length > 1
          ? `跨${blocks.length}个版本增量更新说明`
          : `v${normalizeVer(selectedEntry.version)} 版本说明`;

      notesList.innerHTML = blocks
        .map((item) => {
          const v = normalizeVer(item.version);
          const badgeCls =
            item.relation === "newer"
              ? "tag tag-ok"
              : item.relation === "older"
              ? "tag tag-warn"
              : "tag";
          return `
            <div class="release-note-block">
              <div class="release-note-head">
                <span class="${badgeCls}">v${escapeHtml(v)}</span>
                <span class="field-feedback">${escapeHtml(item.published_at || "")}</span>
              </div>
              <div class="release-note-body">${renderMarkdownNotes(item.release_notes)}</div>
            </div>
          `;
        })
        .join("");
    } else {
      notesWrap.classList.add("hidden");
      notesList.innerHTML = "";
    }

    //底部主执行按钮
    const applyBtn = $("btn-apply-update");
    if (pipelineBusy) {
      applyBtn.className = "btn btn-primary";
      applyBtn.disabled = true;
      const phaseTextMap = {
        downloading: "正在下载安装包...",
        verifying: "正在校验SHA256...",
        installing: "正在替换安装...",
        restarting: "正在自动重启...",
      };
      applyBtn.textContent = phaseTextMap[u.phase] || "正在更新...";
    } else if (selectedEntry && selectedEntry.relation === "newer") {
      applyBtn.className = "btn btn-primary";
      applyBtn.disabled = checkingBusy;
      applyBtn.textContent = `立即更新至 v${normalizeVer(selectedEntry.version)}`;
    } else if (selectedEntry && selectedEntry.relation === "older") {
      applyBtn.className = "btn btn-secondary";
      applyBtn.disabled = checkingBusy;
      applyBtn.textContent = `切换至历史版本 v${normalizeVer(selectedEntry.version)}`;
    } else {
      applyBtn.className = "btn btn-primary hidden";
    }
  }

  async function triggerUpdateCheck(inputObj = {}) {
    updatePollCoord.invalidateInFlight();
    try {
      const st = await invokeCmd("gui_update_check", { input: inputObj });
      applyIncomingUpdateStatus(st);
      return st;
    } catch (err) {
      showToast(String(err));
      return null;
    }
  }

  async function openUpdateModal() {
    appState.updateModalOpen = true;
    $("modal-update").classList.remove("hidden");
    renderUpdateModal();
    syncFastUpdatePolling();

    try {
      const latestSnap = await invokeCmd("gui_update_status");
      applyIncomingUpdateStatus(latestSnap);
    } catch (_) {}

    const u = appState.updateInfo;
    const nowUnix = Math.floor(Date.now() / 1000);
    const stale = !u || !u.last_checked_unix || nowUnix - u.last_checked_unix > 60;
    if (
      !u ||
      (!isActiveUpdatePipelinePhase(u.phase) &&
        u.phase !== "checking" &&
        (stale || Boolean(u.error) || (u.releases || []).length === 0))
    ) {
      triggerUpdateCheck({});
    }
  }

  function closeUpdateModal() {
    appState.updateModalOpen = false;
    $("modal-update").classList.add("hidden");
    syncFastUpdatePolling();
  }

  function setRelaySegmentUI(mode) {
    document.querySelectorAll("#relay-mode-group .sub-tab").forEach((btn) => {
      btn.classList.toggle("is-active", btn.dataset.relayVal === mode);
    });
    $("field-custom-relay").classList.toggle("hidden", mode !== "custom");
  }

  function getSelectedRelayMode() {
    const active = document.querySelector("#relay-mode-group .sub-tab.is-active");
    return active ? active.dataset.relayVal : "disabled";
  }

  async function initServiceGeneratorDefaults() {
    appState.servicePlatform = appState.hostOs || "macos";
    document.querySelectorAll("#service-plat-group .sub-tab").forEach((btn) => {
      btn.classList.toggle("is-active", btn.dataset.svcPlat === appState.servicePlatform);
    });
    if (!$("svc-bin-path").value) {
      $("svc-bin-path").value = appState.cliBinaryPath;
    }
    if (!$("svc-cfg-path").value) {
      $("svc-cfg-path").value = appState.configPath;
    }
    await refreshServiceTemplate();
  }

  async function refreshServiceTemplate() {
    try {
      const code = await invokeCmd("gui_render_service", {
        input: {
          platform: appState.servicePlatform,
          binary_path: $("svc-bin-path").value || appState.cliBinaryPath,
          config_path: $("svc-cfg-path").value || appState.configPath,
        },
      });
      $("svc-output-code").textContent = code;
    } catch (err) {
      $("svc-output-code").textContent = String(err);
    }
  }

  function splitCsvOrLines(raw) {
    return String(raw || "")
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  function buildMappingSpecString() {
    const proto = $("select-map-proto").value;
    const listen = $("input-map-listen").value.trim();
    const target = $("input-map-target").value.trim();
    if (!listen || !target) return null;
    return `${proto}:${listen}:${target}`;
  }

  async function validateMappingPreview() {
    const hint = $("hint-mapping-preview");
    const spec = buildMappingSpecString();
    if (!spec) {
      hint.className = "field-feedback";
      hint.textContent = "填写监听端口与目标地址后自动校验";
      return;
    }
    try {
      const parsed = await invokeCmd("gui_validate_mapping", { spec });
      const peer = $("select-map-peer").value || "对端";
      if (appState.mappingDirection === "forward") {
        hint.className = "field-feedback is-ok";
        hint.textContent = `校验通过: 本地 ${parsed.listen_addr} (${parsed.proto.toUpperCase()}) -> [${peer}] ${parsed.target_host}:${parsed.target_port}`;
      } else {
        hint.className = "field-feedback is-ok";
        hint.textContent = `校验通过: 远端 [${peer}] ${parsed.listen_addr} -> 本地 ${parsed.target_host}:${parsed.target_port}`;
      }
    } catch (err) {
      hint.className = "field-feedback is-err";
      hint.textContent = String(err);
    }
  }

  function getSelectedDiagPeer() {
    const sel = $("select-diag-peer").value;
    if (sel === "__adhoc__") {
      return $("input-diag-adhoc").value.trim();
    }
    return sel;
  }

  function renderDoctorReport(rep) {
    const card = $("card-doctor-result");
    card.classList.remove("hidden");
    $("doctor-platform-tag").textContent = rep.os_platform;

    const listEl = $("doctor-checks-list");
    const checkHtml = (rep.checks || []).map((c) => {
      const cls = c.status === "ok" ? "tag-ok" : c.status === "warn" ? "tag-warn" : "tag-err";
      const label = c.status === "ok" ? "正常" : c.status === "warn" ? "注意" : "异常";
      const quickRelayBtn =
        c.id === "nat_matrix" && c.status !== "ok" && appState.config.node?.relay_mode === "disabled"
          ? `<button type="button" class="btn btn-secondary btn-xs" id="btn-quick-enable-relay">一键启用公共中继辅助</button>`
          : "";
      return `
        <div class="check-row">
          <div class="check-row-head">
            <span class="check-title">${escapeHtml(c.title)}</span>
            <span class="tag ${cls}">${label}</span>
          </div>
          <div class="check-detail">${escapeHtml(c.detail)}</div>
          ${
            c.action_hint
              ? `<div class="check-hint"><span>建议: ${escapeHtml(c.action_hint)}</span>${quickRelayBtn}</div>`
              : ""
          }
        </div>
      `;
    });

    const probeHtml = (rep.peer_probes || []).map((p) => {
      if (p.reachable) {
        return `
          <div class="check-row">
            <div class="check-row-head">
              <span class="check-title">节点探测 [${escapeHtml(p.alias)}]</span>
              <span class="tag tag-ok">已连通 (${escapeHtml(p.path_kind)})</span>
            </div>
            <div class="check-detail">对端地址 ${escapeHtml(p.selected_addr || "-")}，应用层往返延迟 ${(p.rtt_ms ?? 0).toFixed(2)} ms，数据报MTU ${p.datagram_mtu ?? "-"} B</div>
          </div>
        `;
      }
      return `
        <div class="check-row">
          <div class="check-row-head">
            <span class="check-title">节点探测 [${escapeHtml(p.alias)}]</span>
            <span class="tag tag-err">未连通 (${escapeHtml(p.path_kind)})</span>
          </div>
          <div class="check-detail">${escapeHtml(p.error || "连接失败")}</div>
        </div>
      `;
    });

    listEl.innerHTML = checkHtml.concat(probeHtml).join("");

    const quickBtn = $("btn-quick-enable-relay");
    if (quickBtn) {
      quickBtn.addEventListener("click", async () => {
        const nextCfg = structuredClone(appState.config);
        nextCfg.node.relay_mode = "public";
        try {
          const payload = await invokeCmd("gui_apply_config", { config: nextCfg });
          applyBootstrapPayload(payload);
          showToast("已切换为公共中继辅助模式并重连");
        } catch (err) {
          showToast(String(err));
        }
      });
    }
  }

  function renderPingResult(alias, res) {
    const card = $("card-bench-result");
    card.classList.remove("hidden");
    $("bench-card-title").textContent = `节点 [${alias}] 延迟实测`;
    $("bench-path-tag").textContent = res.path_kind;
    $("bench-metrics-grid").innerHTML = `
      <div class="kpi-tile"><span class="kpi-name">平均延迟</span><span class="kpi-val">${res.avg_ms.toFixed(2)} ms</span></div>
      <div class="kpi-tile"><span class="kpi-name">最低延迟</span><span class="kpi-val">${res.min_ms.toFixed(2)} ms</span></div>
      <div class="kpi-tile"><span class="kpi-name">最高延迟</span><span class="kpi-val">${res.max_ms.toFixed(2)} ms</span></div>
      <div class="kpi-tile"><span class="kpi-name">样本序列</span><span class="kpi-val" style="font-size:12px">${res.samples_ms.map((v) => v.toFixed(1)).join(" / ")} ms</span></div>
    `;
  }

  function renderBenchResult(alias, rep) {
    const card = $("card-bench-result");
    card.classList.remove("hidden");
    $("bench-card-title").textContent = `节点 [${alias}] 带宽与实时UDP抖动实测`;
    $("bench-path-tag").textContent = rep.path_kind;
    $("bench-metrics-grid").innerHTML = `
      <div class="kpi-tile"><span class="kpi-name">BBRv3可靠流吞吐</span><span class="kpi-val">${rep.stream_throughput_mbps.toFixed(1)} Mbps</span></div>
      <div class="kpi-tile"><span class="kpi-name">1316B实时UDP吞吐</span><span class="kpi-val">${rep.udp_achieved_mbps.toFixed(1)} Mbps</span></div>
      <div class="kpi-tile"><span class="kpi-name">UDP丢包率</span><span class="kpi-val">${rep.udp_loss_percent.toFixed(2)}%</span></div>
      <div class="kpi-tile"><span class="kpi-name">UDP抖动(Jitter) / RTT</span><span class="kpi-val">${rep.udp_jitter_ms.toFixed(3)} / ${rep.rtt_ms.toFixed(1)} ms</span></div>
    `;
  }

  //绑定全部界面交互事件
  function bindEvents() {
    //顶部主导航
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchMainView(btn.dataset.view));
    });

    //节点与映射子视图切换
    document.querySelectorAll("[data-subview]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.subview;
        document.querySelectorAll("[data-subview]").forEach((b) =>
          b.classList.toggle("is-active", b.dataset.subview === target)
        );
        $("subview-peers-book").classList.toggle("is-active", target === "peers-book");
        $("subview-port-mappings").classList.toggle("is-active", target === "port-mappings");
      });
    });

    //设置子视图切换
    document.querySelectorAll("[data-settings-sub]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.settingsSub;
        document.querySelectorAll("[data-settings-sub]").forEach((b) =>
          b.classList.toggle("is-active", b.dataset.settingsSub === target)
        );
        $("settings-engine-config").classList.toggle("is-active", target === "engine-config");
        $("settings-system-service").classList.toggle("is-active", target === "system-service");
      });
    });

    //顶部控制栏动作
    $("btn-copy-ticket").addEventListener("click", () =>
      copyText(appState.status?.ticket, "本机连接凭证")
    );
    $("btn-copy-nodeid").addEventListener("click", () =>
      copyText(appState.status?.node_id, "节点公钥")
    );
    $("btn-copy-socks5").addEventListener("click", () =>
      copyText(appState.status?.socks5_listen || appState.config.socks5?.listen, "网关地址")
    );
    $("btn-error-goto-settings").addEventListener("click", () => switchMainView("settings"));

    $("btn-goto-mappings").addEventListener("click", () => {
      switchMainView("peers");
      document.querySelector('[data-subview="port-mappings"]').click();
    });
    $("btn-ov-add-peer").addEventListener("click", () => {
      switchMainView("peers");
      document.querySelector('[data-subview="peers-book"]').click();
      $("input-peer-alias").focus();
    });
    $("btn-empty-add-peer").addEventListener("click", () => $("btn-ov-add-peer").click());
    $("btn-ov-doctor").addEventListener("click", () => {
      switchMainView("diagnostics");
      $("btn-run-doctor").click();
    });

    $("btn-attach-daemon").addEventListener("click", async () => {
      try {
        const payload = await invokeCmd("gui_attach_daemon");
        applyBootstrapPayload(payload);
        showToast("已接管正在运行的后台服务");
      } catch (err) {
        showToast(String(err));
      }
    });

    $("btn-toggle-engine").addEventListener("click", async () => {
      const btn = $("btn-toggle-engine");
      btn.disabled = true;
      try {
        if (appState.mode === "stopped") {
          const payload = await invokeCmd("gui_start_embedded");
          applyBootstrapPayload(payload);
          showToast(payload.mode === "attached" ? "已自动接管后台服务" : "内嵌引擎已启动");
        } else {
          const stopRemote = appState.mode === "attached";
          const payload = await invokeCmd("gui_stop_engine", {
            stopExternalDaemon: stopRemote,
          });
          applyBootstrapPayload(payload);
          showToast(stopRemote ? "已停止后台服务" : "内嵌引擎已停止");
        }
      } catch (err) {
        showToast(String(err));
      } finally {
        btn.disabled = false;
      }
    });

    //总览表格事件代理(复制虚拟域名/快捷Ping/快捷压测)
    $("ov-peers-tbody").addEventListener("click", (e) => {
      const domainBtn = e.target.closest("[data-copy-domain]");
      if (domainBtn) {
        copyText(domainBtn.dataset.copyDomain, "虚拟域名");
        return;
      }
      const pingBtn = e.target.closest("[data-quick-ping]");
      if (pingBtn) {
        switchMainView("diagnostics");
        $("select-diag-peer").value = pingBtn.dataset.quickPing;
        $("input-diag-adhoc").classList.add("hidden");
        $("btn-run-ping").click();
        return;
      }
      const benchBtn = e.target.closest("[data-quick-bench]");
      if (benchBtn) {
        switchMainView("diagnostics");
        $("select-diag-peer").value = benchBtn.dataset.quickBench;
        $("input-diag-adhoc").classList.add("hidden");
        $("btn-run-bench").click();
      }
    });

    //对等节点表单实时反馈
    $("input-peer-alias").addEventListener("input", () => {
      const val = $("input-peer-alias").value.trim().toLowerCase();
      const hint = $("hint-peer-domain");
      if (!val) {
        hint.className = "field-feedback";
        hint.textContent = "保存后可通过SOCKS5/HTTP直接访问对应的.xlink域名";
      } else if (!/^[a-z0-9_-]+$/.test(val)) {
        hint.className = "field-feedback is-err";
        hint.textContent = "别名仅建议使用字母、数字、连字符或下划线";
      } else {
        hint.className = "field-feedback is-ok";
        hint.textContent = `虚拟域名路由: ${val}.xlink`;
      }
    });

    $("input-peer-id").addEventListener("input", async () => {
      const raw = $("input-peer-id").value.trim();
      const hint = $("hint-peer-ticket");
      if (!raw) {
        hint.className = "field-feedback";
        hint.textContent = "支持离线签名凭证或固定Ed25519公钥";
        return;
      }
      try {
        const res = await invokeCmd("gui_inspect_peer_input", { input: raw });
        hint.className = "field-feedback is-ok";
        if (res.is_ticket) {
          hint.textContent = `已解析xlk1凭证: 公钥短码 ${res.short_id}，包含${res.direct_addrs.length}个直连地址${res.relay_url ? "与备选中继" : ""}`;
        } else {
          hint.textContent = `已识别有效Ed25519节点公钥(短码 ${res.short_id})，将通过DHT与Pkarr寻址`;
        }
      } catch (err) {
        hint.className = "field-feedback is-err";
        hint.textContent = String(err);
      }
    });

    document.querySelectorAll("[data-route-chip]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const chip = btn.dataset.routeChip;
        const cur = splitCsvOrLines($("input-peer-routes").value);
        if (!cur.includes(chip)) {
          cur.push(chip);
          $("input-peer-routes").value = cur.join(", ");
        }
      });
    });

    $("btn-reset-peer-form").addEventListener("click", () => {
      appState.editingPeerAlias = null;
      $("peer-form-title").textContent = "添加对等节点";
      $("form-peer").reset();
      $("input-peer-alias").disabled = false;
      $("hint-peer-domain").className = "field-feedback";
      $("hint-peer-domain").textContent = "保存后可通过SOCKS5/HTTP直接访问对应的.xlink域名";
      $("hint-peer-ticket").className = "field-feedback";
      $("hint-peer-ticket").textContent = "支持离线签名凭证或固定Ed25519公钥";
    });

    $("form-peer").addEventListener("submit", async (e) => {
      e.preventDefault();
      const alias = $("input-peer-alias").value.trim();
      const rawId = $("input-peer-id").value.trim();
      if (!alias || !rawId) return;

      const nextCfg = structuredClone(appState.config);
      nextCfg.peers = nextCfg.peers || {};
      const existing = nextCfg.peers[alias] || {
        id: null,
        ticket: null,
        direct_addrs: [],
        relay_url: null,
        routes: [],
        forwards: [],
        reverse_forwards: [],
      };

      if (rawId.startsWith("xlk1:")) {
        existing.ticket = rawId;
        existing.id = null;
      } else {
        existing.id = rawId;
        existing.ticket = null;
      }
      existing.routes = splitCsvOrLines($("input-peer-routes").value);
      existing.direct_addrs = splitCsvOrLines($("input-peer-addrs").value);
      nextCfg.peers[alias] = existing;

      const btn = $("btn-save-peer");
      btn.disabled = true;
      try {
        const payload = await invokeCmd("gui_apply_config", { config: nextCfg });
        applyBootstrapPayload(payload);
        $("btn-reset-peer-form").click();
        showToast(`节点 [${alias}] 已保存并生效`);
      } catch (err) {
        showToast(String(err));
      } finally {
        btn.disabled = false;
      }
    });

    $("peer-book-list").addEventListener("click", async (e) => {
      const editBtn = e.target.closest("[data-edit-peer]");
      if (editBtn) {
        const alias = editBtn.dataset.editPeer;
        const pcfg = appState.config.peers?.[alias];
        if (!pcfg) return;
        appState.editingPeerAlias = alias;
        $("peer-form-title").textContent = `编辑节点 [${alias}]`;
        $("input-peer-alias").value = alias;
        $("input-peer-id").value = pcfg.ticket || pcfg.id || "";
        $("input-peer-routes").value = (pcfg.routes || []).join(", ");
        $("input-peer-addrs").value = (pcfg.direct_addrs || []).join(", ");
        $("input-peer-id").dispatchEvent(new Event("input"));
        return;
      }

      const delBtn = e.target.closest("[data-del-peer]");
      if (delBtn) {
        const alias = delBtn.dataset.delPeer;
        const nextCfg = structuredClone(appState.config);
        delete nextCfg.peers[alias];
        if (nextCfg.socks5?.default_peer === alias) {
          nextCfg.socks5.default_peer = null;
        }
        try {
          const payload = await invokeCmd("gui_apply_config", { config: nextCfg });
          applyBootstrapPayload(payload);
          showToast(`已移除节点 [${alias}]`);
        } catch (err) {
          showToast(String(err));
        }
      }
    });

    //端口映射表单与模板芯片
    document.querySelectorAll("[data-map-dir]").forEach((btn) => {
      btn.addEventListener("click", () => {
        appState.mappingDirection = btn.dataset.mapDir;
        document.querySelectorAll("[data-map-dir]").forEach((b) =>
          b.classList.toggle("is-active", b.dataset.mapDir === appState.mappingDirection)
        );
        if (appState.mappingDirection === "forward") {
          $("label-map-listen").textContent = "本地监听地址或端口";
          $("label-map-target").textContent = "远端目标主机与端口";
        } else {
          $("label-map-listen").textContent = "远端监听地址或端口";
          $("label-map-target").textContent = "本地目标主机与端口";
          $("select-map-proto").value = "tcp";
        }
        validateMappingPreview();
      });
    });

    document.querySelectorAll("[data-map-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const [proto, lport, rhost, rport] = btn.dataset.mapPreset.split(":");
        $("select-map-proto").value = appState.mappingDirection === "reverse" ? "tcp" : proto;
        $("input-map-listen").value = `127.0.0.1:${lport}`;
        $("input-map-target").value = `${rhost}:${rport}`;
        validateMappingPreview();
      });
    });

    ["select-map-peer", "select-map-proto", "input-map-listen", "input-map-target"].forEach(
      (id) => {
        $(id).addEventListener("input", validateMappingPreview);
        $(id).addEventListener("change", validateMappingPreview);
      }
    );

    $("form-mapping").addEventListener("submit", async (e) => {
      e.preventDefault();
      const alias = $("select-map-peer").value;
      if (!alias || !appState.config.peers?.[alias]) {
        showToast("请先添加对等节点");
        return;
      }
      const spec = buildMappingSpecString();
      if (!spec) return;

      const nextCfg = structuredClone(appState.config);
      const targetPeer = nextCfg.peers[alias];
      if (appState.mappingDirection === "forward") {
        targetPeer.forwards = targetPeer.forwards || [];
        if (!targetPeer.forwards.includes(spec)) targetPeer.forwards.push(spec);
      } else {
        targetPeer.reverse_forwards = targetPeer.reverse_forwards || [];
        if (!targetPeer.reverse_forwards.includes(spec)) targetPeer.reverse_forwards.push(spec);
      }

      const btn = $("btn-add-mapping");
      btn.disabled = true;
      try {
        const payload = await invokeCmd("gui_apply_config", { config: nextCfg });
        applyBootstrapPayload(payload);
        $("input-map-listen").value = "";
        $("input-map-target").value = "";
        validateMappingPreview();
        showToast("端口映射规则已生效");
      } catch (err) {
        showToast(String(err));
      } finally {
        btn.disabled = false;
      }
    });

    $("mapping-list").addEventListener("click", async (e) => {
      const delBtn = e.target.closest("[data-del-map-peer]");
      if (!delBtn) return;
      const alias = delBtn.dataset.delMapPeer;
      const dir = delBtn.dataset.delMapDir;
      const idx = Number(delBtn.dataset.delMapIdx);
      const nextCfg = structuredClone(appState.config);
      const p = nextCfg.peers?.[alias];
      if (!p) return;
      if (dir === "forward") {
        p.forwards.splice(idx, 1);
      } else {
        p.reverse_forwards.splice(idx, 1);
      }
      try {
        const payload = await invokeCmd("gui_apply_config", { config: nextCfg });
        applyBootstrapPayload(payload);
        showToast("已删除端口映射规则");
      } catch (err) {
        showToast(String(err));
      }
    });

    //网络诊断面板控制
    $("select-diag-peer").addEventListener("change", () => {
      $("input-diag-adhoc").classList.toggle(
        "hidden",
        $("select-diag-peer").value !== "__adhoc__"
      );
    });

    document.querySelectorAll("[data-log-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        appState.logFilter = btn.dataset.logFilter;
        document.querySelectorAll("[data-log-filter]").forEach((b) =>
          b.classList.toggle("is-active", b.dataset.logFilter === appState.logFilter)
        );
        renderEventLogTable();
      });
    });

    $("btn-run-doctor").addEventListener("click", async () => {
      const btn = $("btn-run-doctor");
      btn.disabled = true;
      btn.textContent = "自检中...";
      try {
        const peer = getSelectedDiagPeer();
        const rep = await invokeCmd("gui_run_doctor", {
          peer: peer ? peer : null,
        });
        renderDoctorReport(rep);
        const poll = await invokeCmd("gui_poll_status");
        applyPollPayload(poll);
      } catch (err) {
        showToast(String(err));
      } finally {
        btn.disabled = false;
        btn.textContent = "连通性自检";
      }
    });

    $("btn-run-ping").addEventListener("click", async () => {
      const peer = getSelectedDiagPeer();
      if (!peer) {
        showToast("请选择或输入目标节点");
        return;
      }
      const btn = $("btn-run-ping");
      btn.disabled = true;
      btn.textContent = "测速中...";
      try {
        const res = await invokeCmd("gui_run_ping", { peer, count: 4 });
        renderPingResult(peer, res);
      } catch (err) {
        showToast(String(err));
      } finally {
        btn.disabled = false;
        btn.textContent = "延迟测试";
      }
    });

    $("btn-run-bench").addEventListener("click", async () => {
      const peer = getSelectedDiagPeer();
      if (!peer) {
        showToast("请选择或输入目标节点");
        return;
      }
      const udpMbps = Number($("select-bench-mbps").value) || 80;
      const btn = $("btn-run-bench");
      btn.disabled = true;
      btn.textContent = "压测运行中...";
      try {
        const rep = await invokeCmd("gui_run_bench", {
          peer,
          durationSecs: 3,
          udpMbps,
        });
        renderBenchResult(peer, rep);
      } catch (err) {
        showToast(String(err));
      } finally {
        btn.disabled = false;
        btn.textContent = "带宽与抖动压测";
      }
    });

    $("btn-export-snapshot").addEventListener("click", async () => {
      const btn = $("btn-export-snapshot");
      btn.disabled = true;
      try {
        const json = await invokeCmd("gui_export_snapshot");
        await copyText(json, "脱敏排障快照JSON");
      } catch (err) {
        showToast(String(err));
      } finally {
        btn.disabled = false;
      }
    });

    //设置与服务生成事件
    document.querySelectorAll("#relay-mode-group .sub-tab").forEach((btn) => {
      btn.addEventListener("click", () => setRelaySegmentUI(btn.dataset.relayVal));
    });

    $("btn-toggle-token-vis").addEventListener("click", () => {
      const inp = $("set-auth-token");
      const isPwd = inp.type === "password";
      inp.type = isPwd ? "text" : "password";
      $("btn-toggle-token-vis").textContent = isPwd ? "隐藏" : "显示";
    });

    $("btn-gen-token").addEventListener("click", async () => {
      const tok = await invokeCmd("gui_generate_token");
      $("set-auth-token").value = tok;
      $("set-auth-token").type = "text";
      $("btn-toggle-token-vis").textContent = "隐藏";
    });

    $("set-virtual-dns").addEventListener("change", () => {
      renderVirtualDnsStatusBar();
    });

    $("btn-elevate-vdns").addEventListener("click", async () => {
      const btn = $("btn-elevate-vdns");
      btn.disabled = true;
      btn.textContent = "等待系统授权...";
      try {
        const payload = await invokeCmd("gui_elevate_native_daemon");
        applyBootstrapPayload(payload);
        if (payload.status?.virtual_dns?.active) {
          showToast("已启用*.xlink纯IPv6原生域名直通");
        } else {
          showToast("系统服务已重启，请检查原生域名直通状态");
        }
      } catch (err) {
        showToast(String(err));
      } finally {
        btn.disabled = false;
        btn.textContent = "授权启用直通";
      }
    });

    $("detected-subnet-chips").addEventListener("click", (e) => {
      const chipBtn = e.target.closest("[data-allow-subnet-chip]");
      if (!chipBtn) return;
      const cidr = chipBtn.dataset.allowSubnetChip;
      const cur = splitCsvOrLines($("set-allow-subnets").value);
      if (!cur.includes(cidr)) {
        cur.push(cidr);
        $("set-allow-subnets").value = cur.join(", ");
      }
    });

    $("form-settings").addEventListener("submit", async (e) => {
      e.preventDefault();
      const nextCfg = structuredClone(appState.config);
      const nameVal = $("set-node-name").value.trim();
      nextCfg.node.name = nameVal || null;
      nextCfg.node.bind_port = Number($("set-bind-port").value) || 0;
      const nicVal = $("set-bind-nic").value.trim();
      nextCfg.node.bind_interface = nicVal || null;
      nextCfg.node.bypass_vpn = $("set-bypass-vpn").checked;
      nextCfg.node.auto_connect = $("set-auto-connect").checked;
      nextCfg.node.enable_dht = $("set-enable-dht").checked;
      nextCfg.node.enable_pkarr_https = $("set-enable-pkarr").checked;
      nextCfg.node.relay_mode = getSelectedRelayMode();
      const relayUrlVal = $("set-relay-url").value.trim();
      nextCfg.node.relay_url = relayUrlVal || null;

      const s5Val = $("set-socks5-listen").value.trim();
      if (s5Val) {
        nextCfg.socks5 = {
          listen: s5Val,
          default_peer: nextCfg.socks5?.default_peer || null,
        };
      } else {
        nextCfg.socks5 = null;
      }

      const tokVal = $("set-auth-token").value.trim();
      nextCfg.security.token = tokVal || null;
      nextCfg.security.allow_subnets = splitCsvOrLines($("set-allow-subnets").value);
      nextCfg.security.allow_peers = splitCsvOrLines($("set-allow-peers").value);

      nextCfg.update = nextCfg.update || {
        repo: "Xy718/xlink",
        github_token: null,
        auto_check: true,
      };
      nextCfg.update.auto_check = $("set-auto-update").checked;

      nextCfg.virtual_dns = nextCfg.virtual_dns || {
        enabled: false,
        dns_listen: "127.0.0.1:19853",
        ula_prefix: null,
        sync_hosts: true,
        install_system_resolver: true,
      };
      nextCfg.virtual_dns.enabled = $("set-virtual-dns").checked;

      const btn = $("btn-save-settings");
      btn.disabled = true;
      try {
        const payload = await invokeCmd("gui_apply_config", { config: nextCfg });
        applyBootstrapPayload(payload);
        showToast("设置已保存并热重载生效");
      } catch (err) {
        showToast(String(err));
      } finally {
        btn.disabled = false;
      }
    });

    $("btn-quit-app").addEventListener("click", async () => {
      await invokeCmd("gui_quit_app");
    });

    document.querySelectorAll("#service-plat-group .sub-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        appState.servicePlatform = btn.dataset.svcPlat;
        document.querySelectorAll("#service-plat-group .sub-tab").forEach((b) =>
          b.classList.toggle("is-active", b.dataset.svcPlat === appState.servicePlatform)
        );
        refreshServiceTemplate();
      });
    });

    $("svc-bin-path").addEventListener("input", refreshServiceTemplate);
    $("svc-cfg-path").addEventListener("input", refreshServiceTemplate);
    $("btn-copy-service").addEventListener("click", () =>
      copyText($("svc-output-code").textContent, "服务配置")
    );

    //版本更新弹窗与GitHub授权交互
    $("btn-open-update").addEventListener("click", () => openUpdateModal());
    $("btn-settings-open-update").addEventListener("click", () => openUpdateModal());
    $("btn-close-update-x").addEventListener("click", () => closeUpdateModal());
    $("btn-close-update-footer").addEventListener("click", () => closeUpdateModal());
    $("modal-update").addEventListener("click", (e) => {
      if (e.target === $("modal-update")) {
        closeUpdateModal();
      }
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && appState.updateModalOpen) {
        closeUpdateModal();
      }
    });

    $("btn-update-open-repo").addEventListener("click", async () => {
      const repo =
        appState.updateInfo?.repo || appState.config?.update?.repo || "Xy718/xlink";
      try {
        await invokeCmd("gui_open_external_url", {
          url: `https://github.com/${repo}/releases`,
        });
      } catch (err) {
        showToast(String(err));
      }
    });

    $("select-update-version").addEventListener("change", (e) => {
      appState.selectedUpdateVersion = normalizeVer(e.target.value);
      renderUpdateModal();
    });

    $("btn-check-update").addEventListener("click", () => triggerUpdateCheck({}));

    $("btn-apply-update").addEventListener("click", async () => {
      const targetVer = normalizeVer(appState.selectedUpdateVersion);
      const btn = $("btn-apply-update");
      btn.disabled = true;
      updatePollCoord.invalidateInFlight();
      try {
        const st = await invokeCmd("gui_update_apply", {
          targetVersion: targetVer || null,
        });
        applyIncomingUpdateStatus(st);
      } catch (err) {
        showToast(String(err));
        btn.disabled = false;
      }
    });

    $("btn-gh-web-login").addEventListener("click", async () => {
      updatePollCoord.invalidateInFlight();
      try {
        const st = await invokeCmd("gui_update_gh_login");
        applyIncomingUpdateStatus(st);
      } catch (err) {
        showToast(String(err));
      }
    });

    $("btn-gh-copy-open").addEventListener("click", async () => {
      const code = appState.updateInfo?.gh_user_code || "";
      const verifyUrl =
        appState.updateInfo?.gh_verification_url || "https://github.com/login/device";
      if (code) {
        await copyText(code, "设备授权码");
      }
      try {
        await invokeCmd("gui_open_external_url", { url: verifyUrl });
      } catch (err) {
        showToast(String(err));
      }
    });

    $("btn-gh-cancel-login").addEventListener("click", async () => {
      updatePollCoord.invalidateInFlight();
      try {
        const st = await invokeCmd("gui_update_gh_login_cancel");
        applyIncomingUpdateStatus(st);
      } catch (err) {
        showToast(String(err));
      }
    });

    $("btn-save-upd-token").addEventListener("click", async () => {
      const tok = $("input-upd-gh-token").value.trim();
      if (!tok) {
        showToast("请输入GitHub个人访问令牌");
        return;
      }
      const btn = $("btn-save-upd-token");
      btn.disabled = true;
      try {
        const st = await triggerUpdateCheck({ github_token: tok });
        if (st && !st.error) {
          $("input-upd-gh-token").value = "";
          showToast("访问令牌已保存并完成更新检查");
        }
      } finally {
        btn.disabled = false;
      }
    });

    $("btn-clear-upd-token").addEventListener("click", async () => {
      $("input-upd-gh-token").value = "";
      await triggerUpdateCheck({ clear_token: true });
      showToast("已清除自定义访问令牌");
    });

    //监听系统托盘发来的复制凭证、版本更新与状态刷新事件
    if (tauriEvent && typeof tauriEvent.listen === "function") {
      tauriEvent.listen("tray://copy-ticket", () => {
        copyText(appState.status?.ticket, "本机连接凭证");
      });
      tauriEvent.listen("tray://open-update", () => {
        openUpdateModal();
      });
      tauriEvent.listen("tray://refresh", async () => {
        try {
          const payload = await invokeCmd("gui_bootstrap");
          applyBootstrapPayload(payload);
        } catch (_) {}
      });
    }
  }

  async function boot() {
    bindEvents();
    try {
      const payload = await invokeCmd("gui_bootstrap");
      applyBootstrapPayload(payload);
    } catch (err) {
      showToast(String(err));
    }

    appState.stopStatusPoll = startSerialPollLoop(async () => {
      if (document.hidden) return;
      await statusPollCoord.run(
        () => invokeCmd("gui_poll_status"),
        (poll) => applyPollPayload(poll)
      );
    }, 1800);

    appState.stopBgUpdatePoll = startSerialPollLoop(async () => {
      if (document.hidden || appState.stopFastUpdatePoll) return;
      await updatePollCoord.run(
        () => invokeCmd("gui_update_status"),
        (st) => applyIncomingUpdateStatus(st)
      );
    }, 20000);
  }

  window.addEventListener("DOMContentLoaded", boot);
})();
