(() => {
  "use strict";

  const tauriCore = window.__TAURI__ && window.__TAURI__.core;
  const tauriEvent = window.__TAURI__ && window.__TAURI__.event;
  const setTooltip = (el, text, opts) => {
    if (window.XlinkTooltip && typeof window.XlinkTooltip.set === "function") {
      window.XlinkTooltip.set(el, text, opts);
    }
  };
  const hideTooltip = () => {
    if (window.XlinkTooltip && typeof window.XlinkTooltip.hide === "function") {
      window.XlinkTooltip.hide();
    }
  };
  const iconSvg = (name, size = "sm", className = "") => {
    if (window.XlinkIcons && typeof window.XlinkIcons.svg === "function") {
      return window.XlinkIcons.svg(name, { size, className });
    }
    return "";
  };

  async function invokeCmd(cmd, args = {}) {
    if (!tauriCore || typeof tauriCore.invoke !== "function") {
      throw new Error("Tauri运行时桥接未就绪");
    }
    return tauriCore.invoke(cmd, args);
  }

  //全局前端状态快照
  const appState = {
    version: "0.1.19",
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
      networks: {},
      peers: {},
    },
    status: null,
    updateInfo: null,
    selectedUpdateVersion: "",
    userPickedUpdateVersion: "",
    updateModalOpen: false,
    checkInFlight: false,
    elevateInFlight: false,
    checkPromise: null,
    checkManualPending: false,
    applyInFlight: false,
    applyTargetVersion: "",
    topVersionSig: "",
    updOptionsSig: "",
    updNotesSig: "",
    prevGhLoginPhase: "idle",
    authFoldAutoOpened: false,
    lastError: null,
    selectedNetworkId: "__all__",
    selectedTopoTarget: null,
    editingNetworkId: null,
    netModalGovMode: "ledger",
    inviteModalNetworkId: null,
    inviteGrantMode: "timed",
    inviteTtlSecs: 86400,
    quickPeerEditingAlias: null,
    editingPeerAlias: null,
    mappingDirection: "forward",
    logFilter: "all",
    servicePlatform: "macos",
    topoObserverReady: false,
    topoInteractionReady: false,
    topoOffsets: {},
    activeTopoDrag: null,
    suppressNextTopoClick: false,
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
      cone_nat: ["锥型NAT", "tag-ok"],
      single_stun_reflexive: ["NAT映射已识别", "tag-ok"],
      symmetric_nat: ["对称型NAT4", "tag-warn"],
      udp_blocked_or_unknown: ["UDP受限或未知", "tag-err"],
    };
    return map[kind] || [kind || "未探测", ""];
  }

  function formatRelayMode(mode) {
    const map = {
      disabled: "仅直连零中继",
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
    if (viewName === "overview") {
      requestAnimationFrame(drawTopologySvgLinks);
    }
  }

  //按宿主操作系统切换一体化顶栏自定义窗口控制组(Windows/Linux隐藏系统原生标题栏，macOS保留系统红黄绿控件)
  function detectInitialHostOs() {
    const raw = `${navigator.userAgentData?.platform || ""} ${navigator.platform || ""} ${navigator.userAgent || ""}`.toLowerCase();
    if (raw.includes("win")) return "windows";
    if (raw.includes("linux")) return "linux";
    return "macos";
  }

  function syncMaximizedButtonState(isMaximized) {
    const maxFlag = Boolean(isMaximized);
    document.body.classList.toggle("is-window-maximized", maxFlag);
    const maxBtn = $("btn-win-max");
    if (!maxBtn) return;
    const iconName = maxFlag ? "window-restore" : "window-maximize";
    const label = maxFlag ? "向下还原" : "最大化";
    maxBtn.setAttribute("aria-label", label);
    maxBtn.innerHTML = iconSvg(iconName, "sm");
    if (window.XlinkTooltip && typeof window.XlinkTooltip.set === "function") {
      window.XlinkTooltip.set(maxBtn, label, { pos: "bottom" });
    } else {
      maxBtn.setAttribute("data-tooltip", label);
    }
  }

  async function refreshWindowMaximizedState() {
    if (appState.hostOs === "macos") return;
    try {
      const isMax = await invokeCmd("gui_window_control", { action: "is_maximized" });
      if (typeof isMax === "boolean") {
        syncMaximizedButtonState(isMax);
      }
    } catch (_) {}
  }

  function syncPlatformWindowChrome(hostOs) {
    const useCustom = hostOs === "windows" || hostOs === "linux";
    document.body.classList.toggle("has-custom-titlebar", useCustom);
    const winCtrls = $("window-controls");
    if (winCtrls) {
      winCtrls.classList.toggle("hidden", !useCustom);
    }
    if (useCustom) {
      refreshWindowMaximizedState();
    } else {
      document.body.classList.remove("is-window-maximized");
    }
  }

  //将后端bootstrap完整快照同步至界面
  function applyBootstrapPayload(payload) {
    appState.version = payload.version || payload.status?.version || appState.version;
    appState.mode = payload.mode;
    appState.daemonPid = payload.daemon_pid;
    appState.configPath = payload.config_path;
    appState.cliBinaryPath = payload.cli_binary_path;
    appState.hostOs = payload.host_os || "macos";
    syncPlatformWindowChrome(appState.hostOs);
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
    if (!appState.activeTopoDrag) {
      renderOverview();
    }
    renderVirtualDnsStatusBar();
    renderEventLogTable();
    if (modeChanged) {
      renderPeersAndMappings();
    }
  }

  function renderTopbarAndBanner() {
    const badge = $("mode-badge");
    const pidBadge = $("daemon-pid-badge");
    const btnAttach = $("btn-attach-daemon");
    const btnToggle = $("btn-toggle-engine");
    const btnTicket = $("btn-copy-ticket");

    if (appState.mode === "attached") {
      badge.className = "status-pill pill-ok";
      badge.textContent = "已接管后台服务";
      if (pidBadge) {
        if (appState.daemonPid) {
          pidBadge.textContent = `PID ${appState.daemonPid}`;
          pidBadge.classList.remove("hidden");
        } else {
          pidBadge.classList.add("hidden");
        }
      }
      btnAttach.classList.add("hidden");
      btnToggle.textContent = "停止后台服务";
      btnTicket.disabled = !appState.status?.ticket;
    } else if (appState.mode === "embedded") {
      badge.className = "status-pill pill-ok";
      badge.textContent = "内嵌引擎运行中";
      if (pidBadge) pidBadge.classList.add("hidden");
      btnAttach.classList.add("hidden");
      btnToggle.textContent = "停止引擎";
      btnTicket.disabled = !appState.status?.ticket;
    } else {
      badge.className = "status-pill pill-warn";
      badge.textContent = "引擎未启动";
      if (pidBadge) pidBadge.classList.add("hidden");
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

  function normalizeNetworkId(raw) {
    const clean = String(raw || "")
      .trim()
      .toLowerCase()
      .replace(/[_\s]+/g, "-")
      .replace(/[^a-z0-9-]/g, "")
      .replace(/^-+|-+$/g, "");
    return clean || "default";
  }

  function formatAuthModeLabel(authMode) {
    if (authMode === "ledger") return ["群主托管", "tag-ok"];
    if (authMode === "group_psk") return ["独立PSK", "tag-ok"];
    if (authMode === "locked") return ["未配密钥已锁定", "tag-warn"];
    return ["全局PSK", ""];
  }

  function formatMemberGovRoleBadge(role, ownerCount = 1) {
    if (role === "owner") {
      return [ownerCount > 1 ? "联合群主" : "群主", "tag-ok"];
    }
    if (role === "admin") {
      return ["管理员", "tag-ok"];
    }
    if (role === "member") {
      return ["成员", ""];
    }
    return null;
  }

  function formatLocalGovRoleText(role, ownerCount = 1) {
    if (role === "owner") return ownerCount > 1 ? "我是联合群主" : "我是群主";
    if (role === "admin") return "我是管理员";
    if (role === "member") return "我是成员";
    return "";
  }

  //聚合后端运行态overlay_networks与静态config，引擎未启动时亦可完整渲染多网络组拓扑
  function buildOverlayNetworksViewModel(cfg, st) {
    if (st?.overlay_networks && st.overlay_networks.length > 0) {
      return st.overlay_networks;
    }

    const netMap = new Map();
    Object.entries(cfg.networks || {}).forEach(([rawId, ncfg]) => {
      const id = normalizeNetworkId(rawId);
      const isLedger = ncfg.governance === "ledger";
      netMap.set(id, {
        id,
        name: ncfg.name || id,
        enabled: ncfg.enabled !== false,
        ula_subnet: ncfg.ula_subnet || "待派生ULA /64",
        local_ula: "-",
        dns_zone: id === "default" ? "*.xlink" : `*.${id}.xlink`,
        auth_mode: isLedger ? "ledger" : ncfg.token ? "group_psk" : "global_psk",
        governance: isLedger ? "ledger" : "psk",
        can_invite: !isLedger,
        can_manage_roles: false,
        can_kick: false,
        ledger_seq: 0,
        owner_count: 0,
        issued_grants: [],
        members: [],
      });
    });

    if (!netMap.has("default")) {
      netMap.set("default", {
        id: "default",
        name: "默认Overlay网络",
        enabled: true,
        ula_subnet: cfg.virtual_dns?.ula_prefix || "待派生ULA /64",
        local_ula: "-",
        dns_zone: "*.xlink",
        auth_mode: "global_psk",
        governance: "psk",
        can_invite: true,
        can_manage_roles: false,
        can_kick: false,
        ledger_seq: 0,
        owner_count: 0,
        issued_grants: [],
        members: [],
      });
    }

    Object.entries(cfg.peers || {}).forEach(([alias, pcfg]) => {
      const nid = normalizeNetworkId(pcfg.network || "default");
      if (!netMap.has(nid)) {
        netMap.set(nid, {
          id: nid,
          name: nid,
          enabled: true,
          ula_subnet: "待派生ULA /64",
          local_ula: "-",
          dns_zone: `*.${nid}.xlink`,
          auth_mode: "global_psk",
          members: [],
        });
      }
      const lower = alias.toLowerCase();
      netMap.get(nid).members.push({
        alias,
        peer_id: pcfg.id || (pcfg.ticket ? "xlk1离线凭证" : "-"),
        network_id: nid,
        role: "configured",
        via_peer: null,
        ticket: pcfg.ticket || null,
        domain: `${lower}.xlink`,
        network_domain: `${lower}.${nid}.xlink`,
        ula_ipv6: null,
        connected: false,
        path_kind: "IDLE",
        selected_addr: pcfg.direct_addrs?.[0] || null,
        rtt_ms: null,
        max_datagram_mtu: null,
        tx_mbps: 0,
        rx_mbps: 0,
        forward_count: (pcfg.forwards?.length || 0) + (pcfg.reverse_forwards?.length || 0),
        route_count: pcfg.routes?.length || 0,
      });
    });

    const list = Array.from(netMap.values()).map((n) => ({
      ...n,
      total_members: 1 + n.members.length,
      online_peers: 0,
      configured_peers: n.members.length,
      discovered_peers: 0,
    }));
    list.sort((a, b) => {
      const ad = a.id === "default" ? 1 : 0;
      const bd = b.id === "default" ? 1 : 0;
      return bd - ad || a.id.localeCompare(b.id);
    });
    return list;
  }

  function populateNetworkSelectOptions(selectEl, preferredId) {
    if (!selectEl) return;
    const nets = buildOverlayNetworksViewModel(appState.config, appState.status);
    selectEl.innerHTML = nets
      .map(
        (n) =>
          `<option value="${escapeHtml(n.id)}">${escapeHtml(n.name)} / ${escapeHtml(n.id)}</option>`
      )
      .join("");
    const target = preferredId && nets.some((n) => n.id === preferredId)
      ? preferredId
      : nets[0]?.id || "default";
    selectEl.value = target;
  }

  function renderOverview() {
    const st = appState.status;
    const cfg = appState.config;

    const localName = st?.node_name || cfg.node?.name || "未命名端点";
    $("ov-node-name").textContent = localName;
    $("ov-node-id").textContent = st ? shortId(st.node_id) : "未启动";
    if (st?.node_id) {
      $("ov-node-id").dataset.copyVal = st.node_id;
      $("ov-node-id").dataset.copyLabel = "本机节点公钥";
      setTooltip($("ov-node-id"), `点击复制公钥: ${st.node_id}`, { mono: true });
    } else {
      delete $("ov-node-id").dataset.copyVal;
      setTooltip($("ov-node-id"), "");
    }
    const boundList = st?.bound_addrs || [];
    const bindText = boundList.length ? boundList[0] : `UDP:${cfg.node?.bind_port ?? 19820}`;
    $("ov-bind-addrs").textContent = bindText;
    $("ov-bind-addrs").dataset.copyVal = bindText;
    $("ov-bind-addrs").dataset.copyLabel = "监听端点";
    setTooltip(
      $("ov-bind-addrs"),
      boundList.length > 1 ? `点击复制: ${boundList.join(", ")}` : `点击复制监听端点: ${bindText}`,
      { mono: true }
    );

    const nic = st?.physical_nic;
    const inv = appState.networkInventory;
    const nicName = nic?.interface_name || inv.physical_candidates?.[0]?.name || "默认接口";
    const nicV4 = nic?.ipv4 || inv.physical_candidates?.[0]?.ipv4 || "无IPv4";
    const nicV6 = nic?.ipv6 || inv.physical_candidates?.[0]?.ipv6 || "";
    $("ov-nic-name").textContent = nicName;
    $("ov-nic-v4").textContent = nicV4;
    if (nicV4 && nicV4 !== "无IPv4") {
      $("ov-nic-v4").dataset.copyVal = nicV4;
      $("ov-nic-v4").dataset.copyLabel = "物理网卡IPv4";
      setTooltip($("ov-nic-v4"), "点击复制物理IPv4地址");
    } else {
      delete $("ov-nic-v4").dataset.copyVal;
      setTooltip($("ov-nic-v4"), "");
    }
    $("ov-nic-v6").textContent = nicV6;
    $("ov-nic-v6").classList.toggle("hidden", !nicV6);
    if (nicV6) {
      $("ov-nic-v6").dataset.copyVal = nicV6;
      $("ov-nic-v6").dataset.copyLabel = "物理网卡IPv6";
    } else {
      delete $("ov-nic-v6").dataset.copyVal;
    }
    setTooltip($("ov-nic-v6"), nicV6, { mono: true, overflowOnly: true });

    const vd = st?.virtual_dns;
    const ownTunIf = vd?.interface_name || "";
    const rawSkipped = nic?.skipped_virtual_interfaces || inv.skipped_virtual_interfaces || [];
    const skipped = rawSkipped.filter((item) => {
      const ifName = String(item).split(" ")[0];
      return !ownTunIf || ifName !== ownTunIf;
    });
    const nicBadge = $("ov-nic-badge");
    if (cfg.node?.bypass_vpn) {
      nicBadge.className = "tag tag-ok";
      nicBadge.textContent = skipped.length ? `已隔离${skipped.length}个TUN` : "Underlay直绑";
    } else {
      nicBadge.className = "tag";
      nicBadge.textContent = "未隔离TUN";
    }

    const chipWrap = $("ov-skipped-nics");
    chipWrap.innerHTML = "";
    skipped.slice(0, 3).forEach((item) => {
      const span = document.createElement("span");
      span.className = "mini-chip";
      span.textContent = `避让 ${item.split(" ")[0]}`;
      setTooltip(span, item, { mono: true });
      chipWrap.appendChild(span);
    });

    const nat = st?.nat_profile;
    const [natLabel, natClass] = formatNatKind(nat?.nat_kind);
    const natBadge = $("ov-nat-badge");
    natBadge.className = `tag ${natClass}`;
    natBadge.textContent = natLabel;
    const extDisplay = nat?.external_v4 || (nicV6 ? "IPv6公网直通" : "待STUN探测");
    $("ov-nat-ext").textContent = extDisplay;
    if (nat?.external_v4) {
      $("ov-nat-ext").dataset.copyVal = nat.external_v4;
      $("ov-nat-ext").dataset.copyLabel = "公网映射地址";
      setTooltip($("ov-nat-ext"), "点击复制STUN公网映射端点");
    } else {
      delete $("ov-nat-ext").dataset.copyVal;
      setTooltip($("ov-nat-ext"), "");
    }
    $("ov-nat-kind").textContent = natLabel;
    $("ov-relay-mode").textContent = formatRelayMode(cfg.node?.relay_mode);

    const s5Addr = st?.socks5_listen || cfg.socks5?.listen || "网关已关闭";
    $("ov-socks5-addr").textContent = s5Addr;
    if (s5Addr && s5Addr !== "网关已关闭") {
      $("ov-socks5-addr").dataset.copyVal = s5Addr;
      $("ov-socks5-addr").dataset.copyLabel = "本地网关地址";
      setTooltip($("ov-socks5-addr"), "点击复制本地接入网关地址");
    } else {
      delete $("ov-socks5-addr").dataset.copyVal;
      setTooltip($("ov-socks5-addr"), "");
    }

    const vdnsBadge = $("ov-vdns-badge");
    const vdnsIface = $("ov-vdns-iface");
    if (vdnsBadge) {
      if (appState.elevateInFlight) {
        vdnsBadge.className = "tag tag-warn tag-action";
        vdnsBadge.disabled = true;
        if (vdnsBadge.dataset.vdnsState !== "elevating") {
          vdnsBadge.dataset.vdnsState = "elevating";
          vdnsBadge.textContent = "等待授权...";
        }
        if (vdnsIface) vdnsIface.classList.add("hidden");
        setTooltip(vdnsBadge, "正在等待系统管理员授权启动守护服务");
      } else if (vd?.active) {
        vdnsBadge.className = "tag tag-ok tag-action";
        vdnsBadge.disabled = false;
        if (vdnsBadge.dataset.vdnsState !== "active") {
          vdnsBadge.dataset.vdnsState = "active";
          vdnsBadge.textContent = "ULA直通";
        }
        if (vdnsIface) {
          vdnsIface.textContent = vd.interface_name || "TUN";
          vdnsIface.classList.remove("hidden");
        }
        setTooltip(
          vdnsBadge,
          "RFC 4193纯IPv6虚拟网卡已激活，点击查看*.xlink原生直通设置"
        );
      } else if (vd?.enabled && vd?.privilege_required) {
        vdnsBadge.className = "tag tag-warn tag-action";
        vdnsBadge.disabled = false;
        if (vdnsBadge.dataset.vdnsState !== "pending") {
          vdnsBadge.dataset.vdnsState = "pending";
          vdnsBadge.innerHTML = `<span>ULA待提权</span>${iconSvg("arrow-right", "xs")}`;
        }
        if (vdnsIface) vdnsIface.classList.add("hidden");
        setTooltip(vdnsBadge, "点击直接授权启用*.xlink系统原生域名直通");
      } else {
        vdnsBadge.className = "tag tag-action";
        vdnsBadge.disabled = false;
        if (vdnsBadge.dataset.vdnsState !== "gateway") {
          vdnsBadge.dataset.vdnsState = "gateway";
          vdnsBadge.textContent = "SOCKS5/HTTP网关";
        }
        if (vdnsIface) vdnsIface.classList.add("hidden");
        setTooltip(vdnsBadge, "点击前往开启纯IPv6 ULA系统原生域名直通");
      }
    }

    const totalMappings = countTotalConfigMappings(cfg);
    $("btn-goto-mappings").textContent = `${totalMappings}条转发`;

    //构建并渲染Overlay网络组列表与交互式拓扑画布
    const networks = buildOverlayNetworksViewModel(cfg, st);
    renderTopologyWorkspace(networks, localName, nicName, nicV4, bindText, vd);
  }

  function renderTopologyWorkspace(networks, localName, nicName, nicV4, bindText, vd) {
    $("ov-net-count").textContent = String(networks.length);

    if (
      appState.selectedNetworkId !== "__all__" &&
      !networks.some((n) => n.id === appState.selectedNetworkId)
    ) {
      appState.selectedNetworkId = "__all__";
    }

    const totalPeers = networks.reduce((acc, n) => acc + n.members.length, 0);
    const totalOnline = networks.reduce((acc, n) => acc + n.online_peers, 0);

    //1.渲染左侧Overlay网络组目录
    const listEl = $("ov-network-list");
    const allCardHtml = `
      <div class="net-group-card ${appState.selectedNetworkId === "__all__" ? "is-selected" : ""}" data-select-net="__all__">
        <div class="net-card-top">
          <span class="net-card-title">全部Overlay拓扑视图</span>
          <span class="tag">${networks.length}个组</span>
        </div>
        <div class="net-card-stats">
          <span>加入网络组 ${networks.length}</span>
          <span>在线对端 ${totalOnline} / ${totalPeers}</span>
        </div>
      </div>
    `;

    const cardsHtml = networks
      .map((net) => {
        const isSel = appState.selectedNetworkId === net.id;
        const [authLabel, authCls] = formatAuthModeLabel(net.auth_mode);
        const stateBadge = !net.enabled
          ? `<span class="tag tag-warn">已停用</span>`
          : `<span class="tag ${authCls}">${authLabel}</span>`;
        const isLedger = net.governance === "ledger" || net.auth_mode === "ledger";
        const canInvite = net.can_invite !== false;
        const localRoleLabel = isLedger
          ? formatLocalGovRoleText(net.local_role, net.owner_count || 1)
          : "";
        const localRoleChip = localRoleLabel
          ? `<span class="mini-chip">${escapeHtml(localRoleLabel)}</span>`
          : "";
        const discBadge =
          net.discovered_peers > 0
            ? `<span class="mini-chip">发现 ${net.discovered_peers}</span>`
            : "";
        const zoneText =
          net.dns_zone && net.dns_zone !== "*.xlink"
            ? net.dns_zone
            : `${net.id} / ${net.dns_zone}`;
        return `
          <div class="net-group-card ${isSel ? "is-selected" : ""}" data-select-net="${escapeHtml(net.id)}">
            <div class="net-card-top">
              <span class="net-card-title" data-tooltip="${escapeHtml(net.name)}" data-tooltip-overflow="1">${escapeHtml(net.name)}</span>
              <span class="seg-badges">${localRoleChip}${stateBadge}</span>
            </div>
            <div class="net-card-addr" data-tooltip="RFC 4193虚拟ULA /64子网">${escapeHtml(net.ula_subnet)}</div>
            <div class="net-card-stats">
              <code data-tooltip="网络组标识 ${escapeHtml(net.id)}">${escapeHtml(zoneText)}</code>
              <span class="seg-badges"><span>在线 ${net.online_peers}/${net.members.length}</span>${discBadge}</span>
            </div>
            <div class="net-card-actions">
              ${
                canInvite
                  ? `<button type="button" class="btn btn-secondary btn-xs" data-net-add-peer="${escapeHtml(net.id)}">${iconSvg("plus", "xs")}<span>加节点</span></button><button type="button" class="btn btn-secondary btn-xs" data-net-invite="${escapeHtml(net.id)}">邀请码</button>`
                  : `<span class="mini-chip" data-tooltip="普通成员无签发入组邀请权限">仅群主与管理员可拉人</span>`
              }
              <button type="button" class="btn btn-secondary btn-xs" data-net-edit="${escapeHtml(net.id)}">配置组</button>
            </div>
          </div>
        `;
      })
      .join("");

    const nextListHtml = allCardHtml + cardsHtml;
    if (listEl.dataset.renderedHtml !== nextListHtml) {
      listEl.dataset.renderedHtml = nextListHtml;
      listEl.innerHTML = nextListHtml;
    }

    //2.更新主舞台顶栏作用域信息
    const visibleNets =
      appState.selectedNetworkId === "__all__"
        ? networks
        : networks.filter((n) => n.id === appState.selectedNetworkId);
    const activeSingleNet = visibleNets.length === 1 ? visibleNets[0] : networks[0];

    const scopeCountEl = $("topo-scope-count");
    if (appState.selectedNetworkId === "__all__") {
      $("topo-scope-title").textContent = "全部Overlay网络拓扑";
      if (scopeCountEl) {
        scopeCountEl.className = "count-pill";
        scopeCountEl.textContent = `${networks.length}个组`;
      }
      const firstSub = networks[0]?.ula_subnet || "fd00::/48";
      const umbrella = firstSub.includes("::")
        ? `${firstSub.split(":").slice(0, 3).join(":")}::/48`
        : firstSub;
      $("topo-scope-subnet").textContent = umbrella;
      setTooltip($("topo-scope-subnet"), "本机RFC 4193 ULA /48地址池");
      $("topo-scope-dns").textContent = "*.xlink";
      setTooltip($("topo-scope-dns"), "系统原生Split-DNS根域");
    } else if (activeSingleNet) {
      $("topo-scope-title").textContent = activeSingleNet.name;
      if (scopeCountEl) {
        scopeCountEl.className = "mini-chip mono-chip";
        scopeCountEl.textContent = activeSingleNet.id;
      }
      $("topo-scope-subnet").textContent = activeSingleNet.ula_subnet;
      setTooltip($("topo-scope-subnet"), "当前网络组RFC 4193 ULA /64子网");
      $("topo-scope-dns").textContent = activeSingleNet.dns_zone;
      setTooltip($("topo-scope-dns"), "当前网络组专属DNS域");
    }

    //校准当前选中拓扑节点默认目标
    const allVisibleMembers = [];
    visibleNets.forEach((n) => {
      n.members.forEach((m) => allVisibleMembers.push({ net: n, member: m }));
    });
    if (!appState.selectedTopoTarget) {
      if (allVisibleMembers.length > 0) {
        appState.selectedTopoTarget = {
          kind: "peer",
          alias: allVisibleMembers[0].member.alias,
          networkId: allVisibleMembers[0].net.id,
        };
      } else {
        appState.selectedTopoTarget = { kind: "local" };
      }
    } else if (appState.selectedTopoTarget.kind === "peer") {
      const stillVisible = allVisibleMembers.some(
        (x) =>
          x.member.alias === appState.selectedTopoTarget.alias &&
          x.net.id === appState.selectedTopoTarget.networkId
      );
      if (!stillVisible) {
        appState.selectedTopoTarget =
          allVisibleMembers.length > 0
            ? {
                kind: "peer",
                alias: allVisibleMembers[0].member.alias,
                networkId: allVisibleMembers[0].net.id,
              }
            : { kind: "local" };
      }
    }

    //3.渲染三列混合SVG+DOM网络拓扑图(左:本机端点Hub -> 中:SVG动态贝塞尔隧道 -> 右:Overlay网络组容器与对等节点)
    const isLocalSelected = appState.selectedTopoTarget?.kind === "local";
    const rawLocalUla =
      activeSingleNet?.local_ula && activeSingleNet.local_ula !== "-"
        ? activeSingleNet.local_ula
        : vd?.local_ula || "";
    const hasLocalUla = Boolean(rawLocalUla && rawLocalUla !== "-");
    const s5Display = appState.status?.socks5_listen || appState.config.socks5?.listen || "";
    const localSlug = /^[a-zA-Z0-9_-]+$/.test(localName) ? localName.toLowerCase() : "";
    const localFqdn = localSlug ? `${localSlug}.xlink` : "";
    const isRunning = appState.mode !== "stopped";

    const localAddrChipsHtml =
      localFqdn || hasLocalUla
        ? `<div class="topo-peer-addrs">
            ${
              localFqdn
                ? `<button type="button" class="domain-chip" data-copy-val="${escapeHtml(localFqdn)}" data-copy-label="本机虚拟FQDN" data-tooltip="点击复制本机虚拟FQDN">${escapeHtml(localFqdn)}</button>`
                : ""
            }
            ${
              hasLocalUla
                ? `<button type="button" class="chip-btn mono-chip" data-copy-val="${escapeHtml(rawLocalUla)}" data-copy-label="本机ULA地址" data-tooltip="点击复制本机RFC 4193 ULA地址">${escapeHtml(rawLocalUla)}</button>`
                : ""
            }
          </div>`
        : "";

    const listenValHtml = bindText
      ? `<button type="button" class="kv-copy-btn" data-copy-val="${escapeHtml(bindText)}" data-copy-label="物理监听端点" data-tooltip="点击复制物理监听端点">${escapeHtml(bindText)}</button>`
      : `<span class="meta-note">-</span>`;

    const ingressValHtml = s5Display
      ? `<button type="button" class="kv-copy-btn" data-copy-val="${escapeHtml(s5Display)}" data-copy-label="本地接入网关" data-tooltip="点击复制本地接入网关">${escapeHtml(s5Display)}</button>`
      : `<span class="meta-note">已关闭</span>`;

    const hubHtml = `
      <div class="topo-hub-col">
        <article id="topo-local-hub" class="topo-local-card ${isLocalSelected ? "is-selected" : ""}" data-select-local="1" data-drag-key="local">
          <div class="topo-peer-head">
            <div class="topo-peer-name-group">
              <strong class="topo-node-title" data-tooltip="${escapeHtml(localName)}" data-tooltip-overflow="1">${escapeHtml(localName)}</strong>
              <span class="mini-chip">本机端点</span>
            </div>
            <span class="tag ${isRunning ? "tag-ok" : "tag-warn"}"><span class="status-dot"></span>${isRunning ? "在线" : "离线"}</span>
          </div>
          ${localAddrChipsHtml}
          <div class="topo-kv-list">
            <div class="topo-kv-row">
              <span class="topo-kv-label">物理监听</span>
              <div class="topo-kv-val">
                <code class="mini-chip mono-chip">${escapeHtml(nicName)}</code>
                ${listenValHtml}
              </div>
            </div>
            <div class="topo-kv-row">
              <span class="topo-kv-label">本地接入</span>
              <div class="topo-kv-val">
                ${vd?.active ? `<code class="mini-chip mono-chip" data-tooltip="RFC 4193纯IPv6虚拟网卡">${escapeHtml(vd.interface_name || "TUN")}</code>` : ""}
                ${ingressValHtml}
              </div>
            </div>
          </div>
          <span id="topo-hub-port" class="topo-port-dot topo-port-right ${totalOnline > 0 ? "is-direct" : "is-idle"}"></span>
        </article>
      </div>
    `;

    const groupsHtml = visibleNets
      .map((net) => {
        const [authLabel, authCls] = formatAuthModeLabel(net.auth_mode);
        const isLedger = net.governance === "ledger" || net.auth_mode === "ledger";
        const canInvite = net.can_invite !== false;
        const localRoleText = isLedger
          ? formatLocalGovRoleText(net.local_role, net.owner_count || 1)
          : "";
        const peersHtml = net.members
          .map((m) => {
            const isPeerSel =
              appState.selectedTopoTarget?.kind === "peer" &&
              appState.selectedTopoTarget.alias === m.alias &&
              appState.selectedTopoTarget.networkId === net.id;
            const portCls =
              m.connected && m.path_kind.startsWith("DIRECT")
                ? "is-direct"
                : m.connected && m.path_kind === "RELAY"
                ? "is-relay"
                : "is-idle";

            const govRoleInfo = isLedger
              ? formatMemberGovRoleBadge(m.member_role, net.owner_count || 1)
              : null;
            let roleTag = `<span class="mini-chip">对等节点</span>`;
            if (govRoleInfo) {
              const [gLabel, gCls] = govRoleInfo;
              roleTag = gCls
                ? `<span class="tag ${gCls}">${escapeHtml(gLabel)}</span>`
                : `<span class="mini-chip">${escapeHtml(gLabel)}</span>`;
            } else if (m.role === "inbound") {
              roleTag = `<span class="mini-chip" data-tooltip="对端主动连入并经MeshSync上报身份">入站对端</span>`;
            } else if (m.role === "discovered") {
              roleTag = `<span class="tag tag-warn" data-tooltip="经由同组节点MeshSync自动发现">同组发现</span>`;
            }

            const pathBadge =
              m.role === "discovered" && !isLedger
                ? `<span class="tag tag-warn">经 ${escapeHtml(m.via_peer || "同组节点")} 发现</span>`
                : formatPathBadge(m.path_kind, m.connected);

            const addrInfo = formatTransportAddr(m.selected_addr);
            const underlayHtml =
              m.role === "discovered" && !isLedger
                ? `<span>尚未直连，可一键固化入组</span>`
                : addrInfo.isEmpty
                ? `<button type="button" class="kv-copy-btn" data-copy-val="${escapeHtml(m.peer_id)}" data-copy-label="节点公钥" data-tooltip="点击复制完整节点公钥">公钥 ${escapeHtml(shortId(m.peer_id))}</button>`
                : `<button type="button" class="kv-copy-btn" data-copy-val="${escapeHtml(addrInfo.full)}" data-copy-label="对端传输端点" data-tooltip="点击复制对端传输端点">${escapeHtml(addrInfo.display)}</button>`;
            const metricHtml = m.connected
              ? `<span class="peer-metric-line"><span>RTT ${m.rtt_ms != null ? `${m.rtt_ms.toFixed(1)}ms` : "-"}</span><span class="peer-metric-sep">|</span><span class="rate-pair">${iconSvg("arrow-up", "xs")}<span>${m.tx_mbps.toFixed(2)}</span></span><span class="rate-pair">${iconSvg("arrow-down", "xs")}<span>${m.rx_mbps.toFixed(2)} Mbps</span></span></span>`
              : m.forward_count || m.route_count
              ? `<span>转发${m.forward_count} | 路由${m.route_count}</span>`
              : addrInfo.isEmpty
              ? `<span>待握手建连</span>`
              : `<span>ID ${escapeHtml(shortId(m.peer_id))}</span>`;

            return `
              <article class="topo-peer-card ${isPeerSel ? "is-selected" : ""}"
                data-topo-peer="${escapeHtml(m.alias)}"
                data-topo-net="${escapeHtml(net.id)}"
                data-drag-key="peer:${escapeHtml(net.id)}:${escapeHtml(m.alias)}">
                <span class="topo-port-dot topo-port-left ${portCls}"
                  data-peer-port="${escapeHtml(net.id)}::${escapeHtml(m.alias)}"
                  data-link-connected="${m.connected ? "1" : "0"}"
                  data-link-kind="${escapeHtml(m.path_kind)}"
                  data-link-rtt="${m.rtt_ms != null ? m.rtt_ms.toFixed(1) : ""}"></span>
                <div class="topo-peer-head">
                  <div class="topo-peer-name-group">
                    <strong class="topo-peer-alias" data-tooltip="${escapeHtml(m.alias)}" data-tooltip-overflow="1">${escapeHtml(m.alias)}</strong>
                    ${roleTag}
                  </div>
                  ${pathBadge}
                </div>
                <div class="topo-peer-addrs">
                  <button type="button" class="domain-chip" data-copy-domain="${escapeHtml(m.domain)}" data-tooltip="点击复制虚拟FQDN">${escapeHtml(m.domain)}</button>
                  ${
                    m.ula_ipv6
                      ? `<button type="button" class="chip-btn mono-chip" data-copy-val="${escapeHtml(m.ula_ipv6)}" data-copy-label="节点ULA地址" data-tooltip="点击复制RFC 4193虚拟IPv6地址">${escapeHtml(m.ula_ipv6)}</button>`
                      : ""
                  }
                </div>
                <div class="topo-peer-foot">
                  ${underlayHtml}
                  ${metricHtml}
                </div>
              </article>
            `;
          })
          .join("");

        return `
          <section class="topo-group-zone ${!net.enabled ? "is-disabled" : ""}" data-drag-key="group:${escapeHtml(net.id)}">
            <div class="topo-zone-head" data-group-drag-handle="1">
              <div class="topo-zone-top-row">
                <div class="topo-zone-title-wrap">
                  <span class="topo-zone-name">${escapeHtml(net.name)}</span>
                  <span class="tag ${authCls}">${authLabel}</span>
                  ${localRoleText ? `<span class="mini-chip">${escapeHtml(localRoleText)}</span>` : ""}
                  ${isLedger ? `<code class="mini-chip mono-chip" data-tooltip="G-Set签名CRDT治理账本序号">账本#${net.ledger_seq || 1}</code>` : ""}
                </div>
                <div class="inline-actions">
                  ${canInvite ? `<button type="button" class="chip-btn" data-net-invite="${escapeHtml(net.id)}">邀请码</button>` : ""}
                  <button type="button" class="chip-btn" data-net-edit="${escapeHtml(net.id)}">配置组</button>
                </div>
              </div>
              <div class="topo-zone-sub-row">
                <code class="mini-chip mono-chip">${escapeHtml(net.id)}</code>
                <code class="mini-chip mono-chip" data-tooltip="该Overlay网络组独立RFC 4193 ULA /64子网">${escapeHtml(net.ula_subnet)}</code>
                <code class="mini-chip mono-chip">${escapeHtml(net.dns_zone)}</code>
              </div>
            </div>
            <div class="topo-zone-peers">
              ${peersHtml}
              ${
                canInvite
                  ? `<button type="button" class="topo-add-slot" data-zone-add-peer="${escapeHtml(net.id)}">${iconSvg("plus", "sm")}<span>${isLedger ? `签发入组邀请至 [${escapeHtml(net.name)}]` : `添加对等节点至 [${escapeHtml(net.name)}]`}</span></button>`
                  : ""
              }
            </div>
          </section>
        `;
      })
      .join("");

    $("topo-nodes-layer").innerHTML =
      hubHtml + `<div class="topo-spacer-col"></div><div class="topo-groups-col">${groupsHtml}</div>`;

    applyStoredTopoOffsets();
    renderTopologyInspector(networks, localName, bindText, vd);
    ensureTopologyResizeObserver();
    ensureTopologyDragAndPan();
    drawTopologySvgLinks();
    requestAnimationFrame(drawTopologySvgLinks);
  }

  function renderTopologyInspector(networks, localName, bindText, vd) {
    const bar = $("topo-inspector-bar");
    if (!bar) return;

    const sel = appState.selectedTopoTarget;
    if (!sel || sel.kind === "local") {
      const nodeId = appState.status?.node_id || "";
      bar.innerHTML = `
        <div class="inspector-meta">
          <span class="inspector-title">本机端点: ${escapeHtml(localName)}</span>
          <code class="mini-chip mono-chip" data-tooltip="${escapeHtml(nodeId)}" data-tooltip-mono="1">${escapeHtml(shortId(nodeId))}</code>
          ${
            vd?.active
              ? `<button type="button" class="tag tag-ok tag-action" data-insp-goto-settings="1" data-tooltip="点击查看*.xlink原生直通设置">ULA直通已激活</button><code class="mini-chip mono-chip">${escapeHtml(vd.interface_name || "TUN")}</code>`
              : vd?.enabled && vd?.privilege_required
                ? `<button type="button" class="tag tag-warn tag-action" data-insp-elevate-ula="1" ${appState.elevateInFlight ? "disabled" : ""} data-tooltip="点击直接授权启用*.xlink系统原生域名直通"><span>${appState.elevateInFlight ? "等待授权..." : "ULA待提权"}</span>${appState.elevateInFlight ? "" : iconSvg("arrow-right", "xs")}</button>`
                : `<button type="button" class="tag tag-action" data-insp-goto-settings="1" data-tooltip="点击前往开启纯IPv6 ULA系统原生域名直通">纯用户态网关模式</button>`
          }
        </div>
        <div class="inline-actions">
          <button type="button" class="btn btn-secondary btn-xs" data-insp-copy-ticket="1">复制凭证</button>
          <button type="button" class="btn btn-secondary btn-xs" data-insp-open-create-net="1">${iconSvg("plus", "xs")}<span>创建网络组</span></button>
          <button type="button" class="btn btn-secondary btn-xs" data-insp-goto-settings="1">网络与ULA设置</button>
        </div>
      `;
      return;
    }

    const net = networks.find((n) => n.id === sel.networkId) || networks[0];
    const member = net?.members.find((m) => m.alias === sel.alias);
    if (!net || !member) {
      appState.selectedTopoTarget = { kind: "local" };
      renderTopologyInspector(networks, localName, bindText, vd);
      return;
    }

    const isLedger = net.governance === "ledger" || net.auth_mode === "ledger";
    const mRole = member.member_role || "";
    const govBadgeInfo = isLedger
      ? formatMemberGovRoleBadge(mRole, net.owner_count || 1)
      : null;
    const govRoleChipHtml = govBadgeInfo
      ? `<span class="tag ${govBadgeInfo[1]}">${escapeHtml(govBadgeInfo[0])}</span>`
      : "";

    let govActionsHtml = "";
    if (isLedger) {
      const roleBtns = [];
      if (net.can_manage_roles) {
        if (mRole !== "owner") {
          roleBtns.push(
            `<button type="button" class="btn btn-secondary btn-xs" data-gov-net="${escapeHtml(net.id)}" data-gov-peer="${escapeHtml(member.peer_id)}" data-gov-alias="${escapeHtml(member.alias)}" data-gov-set-role="owner">设为联合群主</button>`
          );
        }
        if (mRole !== "admin") {
          roleBtns.push(
            `<button type="button" class="btn btn-secondary btn-xs" data-gov-net="${escapeHtml(net.id)}" data-gov-peer="${escapeHtml(member.peer_id)}" data-gov-alias="${escapeHtml(member.alias)}" data-gov-set-role="admin">设为管理员</button>`
          );
        }
        if (mRole === "admin" || (mRole === "owner" && (net.owner_count || 1) > 1)) {
          roleBtns.push(
            `<button type="button" class="btn btn-secondary btn-xs" data-gov-net="${escapeHtml(net.id)}" data-gov-peer="${escapeHtml(member.peer_id)}" data-gov-alias="${escapeHtml(member.alias)}" data-gov-set-role="member">设为成员</button>`
          );
        }
      }
      const targetPrivileged = mRole === "owner" || mRole === "admin";
      const allowKickTarget =
        net.can_kick &&
        (net.can_manage_roles
          ? mRole !== "owner" || (net.owner_count || 1) > 1
          : !targetPrivileged);
      if (allowKickTarget) {
        roleBtns.push(
          `<button type="button" class="btn btn-danger-outline btn-xs" data-gov-kick-net="${escapeHtml(net.id)}" data-gov-kick-peer="${escapeHtml(member.peer_id)}" data-gov-kick-alias="${escapeHtml(member.alias)}">移出并吊销</button>`
        );
      }
      govActionsHtml = roleBtns.join("");
    }

    if (member.role === "discovered" || member.role === "inbound") {
      const roleDesc = member.role === "discovered" ? "同组节点" : "入站连接对端";
      bar.innerHTML = `
        <div class="inspector-meta">
          <span class="inspector-title">${escapeHtml(roleDesc)}: ${escapeHtml(member.alias)}</span>
          ${govRoleChipHtml}
          <span class="tag">所属组: ${escapeHtml(net.name)}</span>
          <code class="mini-chip mono-chip">${escapeHtml(net.id)}</code>
          <code class="mini-chip mono-chip">${escapeHtml(shortId(member.peer_id))}</code>
        </div>
        <div class="inline-actions">
          ${
            member.connected
              ? `<button type="button" class="btn btn-secondary btn-xs" data-quick-ping="${escapeHtml(member.peer_id)}">测延迟</button>`
              : ""
          }
          ${govActionsHtml}
          <button type="button" class="btn btn-primary btn-xs"
            data-adopt-alias="${escapeHtml(member.alias)}"
            data-adopt-id="${escapeHtml(member.ticket || member.peer_id)}"
            data-adopt-net="${escapeHtml(net.id)}">固化至通讯录</button>
        </div>
      `;
      return;
    }

    bar.innerHTML = `
      <div class="inspector-meta">
        <span class="inspector-title">${escapeHtml(member.alias)}</span>
        ${govRoleChipHtml}
        <span class="tag">${escapeHtml(net.name)}</span>
        <code class="mini-chip mono-chip" data-tooltip="QUIC数据报最大传输单元">MTU ${member.max_datagram_mtu ?? "-"} B</code>
        <span class="mini-chip">转发 ${member.forward_count}</span>
        <span class="mini-chip">路由 ${member.route_count}</span>
      </div>
      <div class="inline-actions">
        <button type="button" class="btn btn-secondary btn-xs" data-quick-ping="${escapeHtml(member.alias)}">测延迟</button>
        <button type="button" class="btn btn-secondary btn-xs" data-quick-bench="${escapeHtml(member.alias)}">带宽压测</button>
        <button type="button" class="btn btn-secondary btn-xs" data-insp-port-fwd="${escapeHtml(member.alias)}">端口转发</button>
        <button type="button" class="btn btn-secondary btn-xs" data-qp-edit="${escapeHtml(member.alias)}">编辑节点</button>
        ${
          isLedger && govActionsHtml
            ? govActionsHtml
            : `<button type="button" class="btn btn-danger-outline btn-xs" data-qp-delete="${escapeHtml(member.alias)}">移除</button>`
        }
      </div>
    `;
  }

  function applyStoredTopoOffsets() {
    const layer = $("topo-nodes-layer");
    const resetBtn = $("btn-topo-reset-layout");
    if (!layer) return;
    let hasAnyOffset = false;
    layer.querySelectorAll("[data-drag-key]").forEach((el) => {
      const key = el.dataset.dragKey;
      const off = key ? appState.topoOffsets[key] : null;
      if (off && (Math.abs(off.x) > 0.5 || Math.abs(off.y) > 0.5)) {
        hasAnyOffset = true;
        el.style.transform = `translate3d(${Math.round(off.x)}px, ${Math.round(off.y)}px, 0)`;
      } else {
        el.style.transform = "";
      }
    });
    if (resetBtn) {
      resetBtn.classList.toggle("hidden", !hasAnyOffset);
    }
  }

  function ensureTopologyDragAndPan() {
    if (appState.topoInteractionReady) return;
    const scrollBox = $("topo-canvas-scroll");
    if (!scrollBox) return;
    appState.topoInteractionReady = true;

    const resetBtn = $("btn-topo-reset-layout");
    if (resetBtn) {
      resetBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        appState.topoOffsets = {};
        applyStoredTopoOffsets();
        requestAnimationFrame(drawTopologySvgLinks);
      });
    }

    let rafId = 0;
    const scheduleLinkRedraw = () => {
      if (rafId) return;
      rafId = requestAnimationFrame(() => {
        rafId = 0;
        drawTopologySvgLinks();
      });
    };

    scrollBox.addEventListener("pointerdown", (e) => {
      if (e.button !== 0) return;
      if (e.target.closest("button, a, input, select, textarea")) return;

      const sel = window.getSelection && window.getSelection();
      if (sel && sel.rangeCount > 0) sel.removeAllRanges();

      //优先匹配节点卡片；若点在网络组头部区域则整体拖拽该Overlay网络组容器
      let dragEl = e.target.closest(".topo-local-card, .topo-peer-card");
      if (!dragEl && e.target.closest("[data-group-drag-handle]")) {
        dragEl = e.target.closest(".topo-group-zone");
      }

      if (dragEl && dragEl.dataset.dragKey) {
        const key = dragEl.dataset.dragKey;
        const base = appState.topoOffsets[key] || { x: 0, y: 0 };
        appState.activeTopoDrag = {
          mode: "node",
          pointerId: e.pointerId,
          el: dragEl,
          key,
          startX: e.clientX,
          startY: e.clientY,
          baseX: base.x,
          baseY: base.y,
          moved: false,
        };
        return;
      }

      //点击空白点阵背景拖动时平滑平移拓扑画布视口
      appState.activeTopoDrag = {
        mode: "pan",
        pointerId: e.pointerId,
        startX: e.clientX,
        startY: e.clientY,
        baseScrollLeft: scrollBox.scrollLeft,
        baseScrollTop: scrollBox.scrollTop,
        moved: false,
      };
    });

    window.addEventListener("pointermove", (e) => {
      const drag = appState.activeTopoDrag;
      if (!drag || e.pointerId !== drag.pointerId) return;
      const dx = e.clientX - drag.startX;
      const dy = e.clientY - drag.startY;

      if (!drag.moved && Math.hypot(dx, dy) < 4) return;

      if (!drag.moved) {
        drag.moved = true;
        hideTooltip();
        const sel = window.getSelection && window.getSelection();
        if (sel && sel.rangeCount > 0) sel.removeAllRanges();
        if (drag.mode === "node" && drag.el) {
          drag.el.classList.add("is-dragging");
        } else {
          scrollBox.classList.add("is-panning");
        }
      }

      e.preventDefault();
      if (drag.mode === "node" && drag.el) {
        const nx = Math.max(-220, Math.min(480, drag.baseX + dx));
        const ny = Math.max(-260, Math.min(420, drag.baseY + dy));
        appState.topoOffsets[drag.key] = { x: nx, y: ny };
        drag.el.style.transform = `translate3d(${Math.round(nx)}px, ${Math.round(ny)}px, 0)`;
        scheduleLinkRedraw();
      } else if (drag.mode === "pan") {
        scrollBox.scrollLeft = drag.baseScrollLeft - dx;
        scrollBox.scrollTop = drag.baseScrollTop - dy;
        scheduleLinkRedraw();
      }
    });

    const finishDrag = (e) => {
      const drag = appState.activeTopoDrag;
      if (!drag || (e && e.pointerId !== undefined && e.pointerId !== drag.pointerId)) return;
      appState.activeTopoDrag = null;
      scrollBox.classList.remove("is-panning");
      if (drag.el) {
        drag.el.classList.remove("is-dragging");
      }
      if (drag.moved) {
        appState.suppressNextTopoClick = true;
        setTimeout(() => {
          appState.suppressNextTopoClick = false;
        }, 80);
        const resetBtnEl = $("btn-topo-reset-layout");
        if (resetBtnEl && drag.mode === "node") {
          resetBtnEl.classList.remove("hidden");
        }
        scheduleLinkRedraw();
      }
    };

    window.addEventListener("pointerup", finishDrag);
    window.addEventListener("pointercancel", finishDrag);
  }

  function ensureTopologyResizeObserver() {
    if (appState.topoObserverReady) return;
    appState.topoObserverReady = true;
    window.addEventListener("resize", () => requestAnimationFrame(drawTopologySvgLinks));
    const scrollBox = $("topo-canvas-scroll");
    if (scrollBox) {
      scrollBox.addEventListener("scroll", () => requestAnimationFrame(drawTopologySvgLinks));
    }
    if (typeof ResizeObserver === "function" && $("topo-stage-inner")) {
      const ro = new ResizeObserver(() => requestAnimationFrame(drawTopologySvgLinks));
      ro.observe($("topo-stage-inner"));
    }
  }

  //根据本机端点与各Overlay网络组内对等节点的实时DOM锚点坐标绘制三次贝塞尔拓扑连线与链路指标胶囊
  function drawTopologySvgLinks() {
    const svg = $("topo-svg-layer");
    const stage = $("topo-stage-inner");
    const hubPort = $("topo-hub-port");
    if (!svg || !stage || !hubPort) return;

    const stageRect = stage.getBoundingClientRect();
    if (stageRect.width <= 0 || stageRect.height <= 0) return;

    svg.setAttribute("viewBox", `0 0 ${stageRect.width} ${stageRect.height}`);
    svg.setAttribute("width", String(stageRect.width));
    svg.setAttribute("height", String(stageRect.height));

    const hubRect = hubPort.getBoundingClientRect();
    const x1 = hubRect.left + hubRect.width / 2 - stageRect.left;
    const y1 = hubRect.top + hubRect.height / 2 - stageRect.top;

    const peerPorts = stage.querySelectorAll("[data-peer-port]");
    if (peerPorts.length === 0) {
      svg.innerHTML = "";
      return;
    }

    const parts = [];
    peerPorts.forEach((portEl) => {
      const pr = portEl.getBoundingClientRect();
      const x2 = pr.left + pr.width / 2 - stageRect.left;
      const y2 = pr.top + pr.height / 2 - stageRect.top;
      const dx = Math.max(54, (x2 - x1) * 0.48);
      const cx1 = x1 + dx;
      const cx2 = x2 - dx;
      const d = `M ${x1.toFixed(1)} ${y1.toFixed(1)} C ${cx1.toFixed(1)} ${y1.toFixed(1)}, ${cx2.toFixed(1)} ${y2.toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}`;

      const connected = portEl.dataset.linkConnected === "1";
      const kind = portEl.dataset.linkKind || "IDLE";
      const rtt = portEl.dataset.linkRtt || "";

      let pathCls = "topo-link-idle";
      let pillCls = "";
      let labelText = kind === "DISCOVERED" ? "同组发现" : "IDLE";

      if (connected && kind.startsWith("DIRECT")) {
        pathCls = "topo-link-direct";
        pillCls = "is-direct";
        const vTag = kind === "DIRECT_IPV6" ? "QUIC v6" : "QUIC v4";
        labelText = rtt ? `${vTag} ${rtt}ms` : vTag;
      } else if (connected && kind === "RELAY") {
        pathCls = "topo-link-relay";
        pillCls = "is-relay";
        labelText = rtt ? `RELAY ${rtt}ms` : "RELAY";
      }

      parts.push(`<path class="topo-link-path ${pathCls}" d="${d}" />`);
      if (connected && pathCls === "topo-link-direct") {
        parts.push(`<path class="topo-link-pulse" d="${d}" />`);
      }

      //三次贝塞尔中点(t=0.5)放置水平链路状态与RTT胶囊
      const mx = 0.125 * x1 + 0.375 * cx1 + 0.375 * cx2 + 0.125 * x2;
      const my = 0.125 * y1 + 0.375 * y1 + 0.375 * y2 + 0.125 * y2;
      const pillW = Math.max(66, labelText.length * 6.7 + 16);
      const pillH = 19;
      parts.push(
        `<g transform="translate(${mx.toFixed(1)}, ${my.toFixed(1)})">` +
          `<rect class="topo-link-pill-bg ${pillCls}" x="${(-pillW / 2).toFixed(1)}" y="${(-pillH / 2).toFixed(1)}" width="${pillW.toFixed(1)}" height="${pillH}" />` +
          `<text class="topo-link-pill-text ${pillCls}" x="0" y="0">${escapeHtml(labelText)}</text>` +
        `</g>`
      );
    });

    svg.innerHTML = parts.join("");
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

    populateNetworkSelectOptions(
      $("select-peer-network"),
      $("select-peer-network")?.value || "default"
    );
    const nets = buildOverlayNetworksViewModel(appState.config, appState.status);
    const netNameMap = new Map(nets.map((n) => [n.id, n.name]));

    const bookEl = $("peer-book-list");
    if (entries.length === 0) {
      bookEl.innerHTML = `<div class="empty-box"><p class="empty-title">尚未添加对等节点，请在右侧填写别名与连接凭证</p></div>`;
    } else {
      bookEl.innerHTML = entries
        .map(([alias, pcfg]) => {
          const idSource = pcfg.ticket ? "xlk1连接凭证" : shortId(pcfg.id || "");
          const nid = normalizeNetworkId(pcfg.network || "default");
          const netLabel = netNameMap.get(nid) || nid;
          const routeCount = pcfg.routes?.length || 0;
          const fwdCount = (pcfg.forwards?.length || 0) + (pcfg.reverse_forwards?.length || 0);
          return `
            <div class="list-row-card">
              <div class="list-row-meta">
                <div class="list-row-title">
                  <span>${escapeHtml(alias)}</span>
                  <span class="tag">${escapeHtml(alias)}.xlink</span>
                  <span class="mini-chip">组: ${escapeHtml(netLabel)}</span>
                </div>
                <div class="list-row-sub" data-tooltip="${escapeHtml(`${idSource} | 子网路由${routeCount}条 | 端口转发${fwdCount}条`)}" data-tooltip-overflow="1">${escapeHtml(idSource)} | 子网路由${routeCount}条 | 端口转发${fwdCount}条</div>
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
                <div class="list-row-sub" data-tooltip="${escapeHtml(m.spec)}" data-tooltip-mono="1" data-tooltip-overflow="1">${escapeHtml(m.spec)}</div>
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
    setTooltip($("settings-config-path"), appState.configPath, {
      mono: true,
      overflowOnly: true,
    });

    //填充真实检测到的物理网卡候选下拉框
    const nicSelect = $("set-bind-nic");
    const currentNic = cfg.node?.bind_interface || "";
    const candidates = appState.networkInventory?.physical_candidates || [];
    let nicHtml = `<option value="">自动优选物理网卡</option>`;
    candidates.forEach((c) => {
      const desc = [c.ipv4, c.ipv6 ? "IPv6" : null].filter(Boolean).join(", ");
      nicHtml += `<option value="${escapeHtml(c.name)}">${escapeHtml(c.name)}${desc ? ` — ${escapeHtml(desc)}` : ""}</option>`;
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
              `<button type="button" class="chip-btn" data-allow-subnet-chip="${escapeHtml(cidr)}">${iconSvg("plus", "xs")}<span>${escapeHtml(cidr)}</span></button>`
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
      tag.textContent = "已生效";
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
    if (appState.checkInFlight || appState.applyInFlight) return true;
    const u = appState.updateInfo;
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
      const sig = `${ver}|${hasUpd ? 1 : 0}|${latest}`;
      if (appState.topVersionSig !== sig) {
        appState.topVersionSig = sig;
        topBtn.classList.toggle("has-update", hasUpd);
        topBtn.innerHTML = hasUpd
          ? `<span>v${escapeHtml(ver)}</span>${iconSvg("arrow-up", "xs")}`
          : `<span>v${escapeHtml(ver)}</span>`;
        setTooltip(
          topBtn,
          hasUpd && latest ? `发现新版本v${latest}，点击打开更新面板` : "查看版本与检查更新",
          { pos: "bottom" }
        );
      }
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
      auth_source: "public",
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

    const curVer = normalizeVer(u.current_version || appState.version || "0.1.19");
    const curSem = parseSemver(curVer);
    const repo = u.repo || appState.config?.update?.repo || "Xy718/xlink";
    const repoTextEl = $("upd-repo-text");
    if (repoTextEl) {
      repoTextEl.textContent = repo;
    } else {
      $("btn-update-open-repo").innerHTML = `<span>${escapeHtml(repo)}</span>${iconSvg("external-link", "xs")}`;
    }

    $("upd-cur-ver").textContent = `v${curVer}`;

    const rawReleases = (u.releases || []).map((r) => {
      const rv = normalizeVer(r.version);
      const rs = parseSemver(rv);
      let rel = r.relation;
      if (curSem && rs) {
        const cmp = compareSemver(rs, curSem);
        rel = cmp > 0 ? "newer" : cmp === 0 ? "current" : "older";
      }
      return { ...r, version: rv, relation: rel };
    });
    const releases = [...rawReleases];
    //确保当前运行版本始终在下拉列表中可选，避免远端缓存尚未包含当前版本时被迫落到历史版本
    if (releases.length > 0 && !releases.some((r) => r.relation === "current")) {
      releases.push({
        version: curVer,
        published_at: "",
        is_latest: false,
        relation: "current",
        asset_name: "",
        asset_size: 0,
        release_notes: "当前正在运行的版本。",
      });
      releases.sort((a, b) => {
        const sa = parseSemver(a.version);
        const sb = parseSemver(b.version);
        if (sa && sb) return compareSemver(sb, sa);
        return 0;
      });
    }

    const selRow = $("upd-target-selector-row");
    const selEl = $("select-update-version");
    const pipelineActive = isActiveUpdatePipelinePhase(u.phase);
    const pipelineBusy = pipelineActive || appState.applyInFlight;
    const checkingBusy = !pipelineBusy && (u.phase === "checking" || appState.checkInFlight);

    if (releases.length > 0) {
      selRow.classList.remove("hidden");
      const optionsSig = releases
        .map(
          (r) =>
            `${normalizeVer(r.version)}:${r.relation}:${r.is_latest ? 1 : 0}:${r.published_at || ""}`
        )
        .join("|");
      if (appState.updOptionsSig !== optionsSig || selEl.options.length !== releases.length) {
        appState.updOptionsSig = optionsSig;
        selEl.innerHTML = releases
          .map((r) => {
            const v = normalizeVer(r.version);
            let tagText = "";
            if (r.is_latest && r.relation === "newer") {
              tagText = " — 最新可升级";
            } else if (r.relation === "newer") {
              tagText = " — 可升级";
            } else if (r.relation === "current") {
              tagText = " — 当前运行版本";
            } else {
              tagText = " — 历史版本";
            }
            const datePart = r.published_at ? ` / ${r.published_at}` : "";
            return `<option value="${escapeHtml(v)}">v${escapeHtml(v)}${escapeHtml(tagText)}${escapeHtml(datePart)}</option>`;
          })
          .join("");
      }

      const newestUpgrade = releases.find((r) => r.relation === "newer");
      const currentEntry = releases.find((r) => r.relation === "current");
      const activeTargetVer =
        (pipelineActive && u.target_version) ||
        (appState.applyInFlight && appState.applyTargetVersion) ||
        "";
      //默认目标:有新版本时指向最新可升级版，无新版本时始终指向当前运行版本，绝不自动选中历史回退版
      const defaultTargetVer = activeTargetVer
        ? normalizeVer(activeTargetVer)
        : newestUpgrade
        ? normalizeVer(newestUpgrade.version)
        : currentEntry
        ? normalizeVer(currentEntry.version)
        : curVer;

      if (
        appState.userPickedUpdateVersion &&
        releases.some(
          (r) => normalizeVer(r.version) === normalizeVer(appState.userPickedUpdateVersion)
        )
      ) {
        appState.selectedUpdateVersion = normalizeVer(appState.userPickedUpdateVersion);
      } else {
        appState.userPickedUpdateVersion = "";
        appState.selectedUpdateVersion = defaultTargetVer;
      }
      if (selEl.value !== appState.selectedUpdateVersion) {
        selEl.value = appState.selectedUpdateVersion;
      }
      selEl.disabled = pipelineBusy;
    } else {
      selRow.classList.add("hidden");
      if (appState.updOptionsSig !== "") {
        appState.updOptionsSig = "";
        selEl.innerHTML = "";
      }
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
    } else if (!checkingBusy && u.error && !u.has_update) {
      behindTag.className = "tag tag-err";
      behindTag.textContent = "检查异常";
    } else if (u.last_checked_at && !u.error) {
      behindTag.className = "tag";
      behindTag.textContent = "已是最新";
    } else {
      behindTag.className = "tag hidden";
    }

    //右侧上次检查时间芯片与检查更新按钮同行并排
    const checkedChip = $("upd-checked-chip");
    if (checkedChip) {
      if (u.last_checked_at) {
        checkedChip.textContent = `上次检查 ${u.last_checked_at}`;
        checkedChip.classList.remove("hidden");
      } else {
        checkedChip.classList.add("hidden");
      }
    }

    const checkBtn = $("btn-check-update");
    checkBtn.disabled = checkingBusy || pipelineBusy;
    checkBtn.classList.toggle("is-busy", checkingBusy);
    checkBtn.textContent = checkingBusy ? "检查中..." : "检查更新";

    //下载校验安装单调进度卡
    const progBox = $("upd-progress-box");
    const progBytes = $("upd-progress-bytes");
    if (pipelineBusy || u.phase === "done") {
      progBox.classList.remove("hidden");
      const startingApply = appState.applyInFlight && !pipelineActive && u.phase !== "done";
      const pct = startingApply
        ? 3
        : Math.max(3, Math.min(100, Number(u.progress_pct || 0)));
      const detailMsg = startingApply
        ? appState.applyTargetVersion
          ? `正在准备下载v${appState.applyTargetVersion}安装包...`
          : "正在准备自动更新..."
        : u.message || "正在执行自动更新...";
      if (progBytes) {
        if (!startingApply && u.phase === "downloading" && u.total_bytes > 0) {
          progBytes.textContent = `${formatBytes(u.downloaded_bytes)} / ${formatBytes(u.total_bytes)}`;
          progBytes.classList.remove("hidden");
        } else {
          progBytes.classList.add("hidden");
        }
      }
      $("upd-progress-msg").textContent = detailMsg;
      $("upd-progress-pct").textContent = `${pct}%`;
      $("upd-progress-fill").style.width = `${pct}%`;
    } else {
      progBox.classList.add("hidden");
      if (progBytes) progBytes.classList.add("hidden");
    }

    //错误卡片
    const errBox = $("upd-error-box");
    const combinedErr = u.error || "";
    if (combinedErr) {
      errBox.textContent = combinedErr;
      errBox.classList.remove("hidden");
    } else {
      errBox.textContent = "";
      errBox.classList.add("hidden");
    }

    //访问令牌折叠面板(公开仓库与常规网络状态一律隐藏，仅在已配置自定义令牌或触发HTTP 401/403/404/429鉴权/限流错误时按需显示)
    const authBadge = $("upd-auth-badge");
    const authMap = {
      custom_token: ["已配置访问令牌", "tag tag-ok"],
      env_token: ["环境变量令牌", "tag tag-ok"],
      public: ["公开匿名访问", "tag"],
      none: ["未配置令牌", "tag tag-warn"],
    };
    const [authLabel, authCls] = authMap[u.auth_source] || ["未配置令牌", "tag tag-warn"];
    authBadge.className = authCls;
    authBadge.textContent = authLabel;

    const authFold = $("upd-auth-fold");
    const isAuthOrRateError =
      /HTTP 401|HTTP 403|HTTP 404|HTTP 429|私有仓库|访问凭证|访问令牌|限流|权限不足/i.test(
        combinedErr
      );
    const isPrivateTokenActive =
      u.auth_source === "custom_token" || u.auth_source === "env_token";
    const showAuthFold = Boolean(isAuthOrRateError || isPrivateTokenActive);

    authFold.classList.toggle("hidden", !showAuthFold);
    if (!showAuthFold) {
      authFold.open = false;
    } else if (!appState.authFoldAutoOpened && isAuthOrRateError) {
      authFold.open = true;
      appState.authFoldAutoOpened = true;
    }

    $("btn-clear-upd-token").classList.toggle("hidden", !u.has_custom_token);
    if (u.has_custom_token && !$("input-upd-gh-token").value) {
      $("input-upd-gh-token").placeholder = "已保存访问令牌，输入新值可覆盖";
    } else if (!u.has_custom_token) {
      $("input-upd-gh-token").placeholder = "ghp_... 或 github_pat_...";
    }

    //多版本累计增量Release Notes
    const notesWrap = $("upd-notes-section");
    const notesList = $("upd-notes-list");
    const assetSizeEl = $("upd-asset-size");
    if (selectedEntry) {
      notesWrap.classList.remove("hidden");
      const sizeStr = formatBytes(selectedEntry.asset_size);
      $("upd-asset-label").textContent = selectedEntry.asset_name || "";
      if (assetSizeEl) {
        if (selectedEntry.asset_name && sizeStr) {
          assetSizeEl.textContent = sizeStr;
          assetSizeEl.classList.remove("hidden");
        } else {
          assetSizeEl.classList.add("hidden");
        }
      }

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

      const notesSig = blocks
        .map(
          (item) =>
            `${normalizeVer(item.version)}:${item.relation}:${item.published_at || ""}:${
              (item.release_notes || "").length
            }`
        )
        .join("|");
      if (appState.updNotesSig !== notesSig || notesList.childElementCount === 0) {
        appState.updNotesSig = notesSig;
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
      }
    } else {
      notesWrap.classList.add("hidden");
      if (appState.updNotesSig !== "") {
        appState.updNotesSig = "";
        notesList.innerHTML = "";
      }
    }

    //底部主执行按钮
    const applyBtn = $("btn-apply-update");
    if (pipelineBusy) {
      applyBtn.className = "btn btn-primary is-busy";
      applyBtn.disabled = true;
      const phaseTextMap = {
        downloading: "正在下载安装包...",
        verifying: "正在校验SHA256...",
        installing: "正在替换安装...",
        restarting: "正在自动重启...",
      };
      applyBtn.textContent =
        appState.applyInFlight && !pipelineActive
          ? "正在启动更新..."
          : phaseTextMap[u.phase] || "正在更新...";
    } else if (selectedEntry && selectedEntry.relation === "newer") {
      applyBtn.className = "btn btn-primary";
      applyBtn.disabled = false;
      applyBtn.textContent = `立即更新至 v${normalizeVer(selectedEntry.version)}`;
    } else if (selectedEntry && selectedEntry.relation === "older") {
      applyBtn.className = "btn btn-secondary";
      applyBtn.disabled = false;
      applyBtn.textContent = `切换至历史版本 v${normalizeVer(selectedEntry.version)}`;
    } else {
      applyBtn.className = "btn btn-primary hidden";
    }
  }

  async function triggerUpdateCheck(inputObj = {}, opts = {}) {
    const isManual = Boolean(opts && opts.manual);
    const hasCredInput = Boolean(
      inputObj && (inputObj.github_token || inputObj.clear_token || inputObj.repo)
    );
    if (isActiveUpdatePipelinePhase(appState.updateInfo?.phase) || appState.applyInFlight) {
      if (isManual) {
        showToast("更新安装正在执行中");
      }
      return appState.updateInfo;
    }
    if (appState.checkPromise && !hasCredInput) {
      if (isManual) {
        appState.checkManualPending = true;
        if (appState.updateModalOpen) {
          renderUpdateModal();
        }
      }
      return appState.checkPromise;
    }

    if (!isActiveUpdatePipelinePhase(appState.updateInfo?.phase)) {
      appState.userPickedUpdateVersion = "";
    }
    appState.checkInFlight = true;
    if (isManual) {
      appState.checkManualPending = true;
    }
    if (appState.updateInfo && !hasCredInput) {
      appState.updateInfo = {
        ...appState.updateInfo,
        error: "",
      };
    }
    if (appState.updateModalOpen) {
      renderUpdateModal();
    }
    syncFastUpdatePolling();
    updatePollCoord.invalidateInFlight();

    const startedAt = Date.now();
    const runPromise = (async () => {
      try {
        const st = await invokeCmd("gui_update_check", { input: inputObj });
        const wantManualToast = appState.checkManualPending;
        if (wantManualToast) {
          const elapsed = Date.now() - startedAt;
          if (elapsed < 220) {
            await new Promise((resolve) => setTimeout(resolve, 220 - elapsed));
          }
        }
        appState.checkInFlight = false;
        appState.checkManualPending = false;
        applyIncomingUpdateStatus(st);
        if (wantManualToast && !hasCredInput && st) {
          if (st.error) {
            showToast("检查更新失败，请查看弹窗提示");
          } else if (st.has_update && st.latest_version) {
            showToast(`检查完成，发现新版本v${normalizeVer(st.latest_version)}`);
          } else {
            const cur = normalizeVer(st.current_version || appState.version || "0.1.18");
            showToast(`检查完成，当前v${cur}已是最新正式版`);
          }
        }
        return st;
      } catch (err) {
        appState.checkInFlight = false;
        appState.checkManualPending = false;
        if (appState.updateModalOpen) {
          renderUpdateModal();
        }
        syncFastUpdatePolling();
        showToast(String(err));
        return null;
      } finally {
        if (appState.checkPromise === runPromise) {
          appState.checkPromise = null;
        }
      }
    })();

    appState.checkPromise = runPromise;
    return runPromise;
  }

  async function openUpdateModal(opts = {}) {
    const forceCheck = Boolean(opts && opts.forceCheck);
    const manual = Boolean(opts && opts.manual);
    hideTooltip();
    appState.updateModalOpen = true;
    if (!isActiveUpdatePipelinePhase(appState.updateInfo?.phase) && !appState.applyInFlight) {
      appState.userPickedUpdateVersion = "";
    }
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
      !isActiveUpdatePipelinePhase(u?.phase) &&
      !appState.applyInFlight &&
      (forceCheck ||
        !u ||
        (u.phase !== "checking" &&
          (stale || Boolean(u.error) || (u.releases || []).length === 0)))
    ) {
      triggerUpdateCheck({}, { manual });
    }
  }

  function closeUpdateModal() {
    hideTooltip();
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
        hint.className = "field-feedback is-ok mapping-preview-flow";
        hint.innerHTML = `<span>校验通过: 本地 ${escapeHtml(parsed.listen_addr)}</span><code class="mini-chip mono-chip">${escapeHtml(parsed.proto.toUpperCase())}</code>${iconSvg("arrow-right", "xs")}<span>[${escapeHtml(peer)}] ${escapeHtml(parsed.target_host)}:${escapeHtml(String(parsed.target_port))}</span>`;
      } else {
        hint.className = "field-feedback is-ok mapping-preview-flow";
        hint.innerHTML = `<span>校验通过: 远端 [${escapeHtml(peer)}] ${escapeHtml(parsed.listen_addr)}</span>${iconSvg("arrow-right", "xs")}<span>本地 ${escapeHtml(parsed.target_host)}:${escapeHtml(String(parsed.target_port))}</span>`;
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
              <div class="seg-badges">
                <code class="mini-chip mono-chip">${escapeHtml(p.path_kind)}</code>
                <span class="tag tag-ok">已连通</span>
              </div>
            </div>
            <div class="check-detail">对端地址 ${escapeHtml(p.selected_addr || "-")}，应用层往返延迟 ${(p.rtt_ms ?? 0).toFixed(2)} ms，数据报MTU ${p.datagram_mtu ?? "-"} B</div>
          </div>
        `;
      }
      return `
        <div class="check-row">
          <div class="check-row-head">
            <span class="check-title">节点探测 [${escapeHtml(p.alias)}]</span>
            <div class="seg-badges">
              <code class="mini-chip mono-chip">${escapeHtml(p.path_kind)}</code>
              <span class="tag tag-err">未连通</span>
            </div>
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
      <div class="kpi-tile"><span class="kpi-name">UDP抖动 / RTT</span><span class="kpi-val">${rep.udp_jitter_ms.toFixed(3)} / ${rep.rtt_ms.toFixed(1)} ms</span></div>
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
    $("btn-ov-edit-local").addEventListener("click", () => {
      switchMainView("settings");
      $("set-node-name").focus();
    });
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

    //Overlay网络组弹窗与首页直达节点管理辅助函数
    function setNetModalGovernanceMode(govMode, isEditingExistingPsk = false) {
      appState.netModalGovMode = govMode === "psk" ? "psk" : "ledger";
      document.querySelectorAll("[data-net-gov]").forEach((b) =>
        b.classList.toggle("is-active", b.dataset.netGov === appState.netModalGovMode)
      );
      const desc = $("hint-net-gov-desc");
      const pskField = $("field-net-psk");
      const upgradeBar = $("net-upgrade-ledger-bar");
      if (appState.netModalGovMode === "ledger") {
        if (desc) {
          desc.textContent = "支持联合群主共治、限时或定向邀请通行证与一键踢人吊销";
        }
        if (pskField) pskField.classList.add("hidden");
      } else {
        if (desc) {
          desc.textContent = "所有持有相同预共享密钥的节点对等接入，兼容传统PSK组网";
        }
        if (pskField) pskField.classList.remove("hidden");
      }
      if (upgradeBar) {
        upgradeBar.classList.toggle("hidden", !isEditingExistingPsk);
      }
    }

    function switchNetModalTab(tabMode) {
      document.querySelectorAll("[data-net-tab]").forEach((b) =>
        b.classList.toggle("is-active", b.dataset.netTab === tabMode)
      );
      $("form-network-group").classList.toggle("hidden", tabMode !== "create");
      $("form-join-network").classList.toggle("hidden", tabMode !== "join");
    }

    function openNetworkModal(mode, networkIdToEdit = null) {
      $("modal-network").classList.remove("hidden");
      if (mode === "join") {
        $("modal-network-title").textContent = "凭邀请码加入Overlay网络组";
        $("net-modal-tabs").classList.remove("hidden");
        switchNetModalTab("join");
        $("input-net-invite").value = "";
        $("hint-net-invite-preview").className = "field-feedback";
        $("hint-net-invite-preview").textContent = "自动校验群主签名通行证或导入PSK引导节点";
        $("input-net-invite").focus();
        return;
      }

      switchNetModalTab("create");
      const govTabsWrap = $("net-gov-mode-group");
      if (networkIdToEdit) {
        const nid = normalizeNetworkId(networkIdToEdit);
        appState.editingNetworkId = nid;
        const nets = buildOverlayNetworksViewModel(appState.config, appState.status);
        const live = nets.find((n) => n.id === nid);
        const rawCfg = appState.config.networks?.[nid] || {};
        const curGov = rawCfg.governance === "ledger" || live?.governance === "ledger" ? "ledger" : "psk";
        $("modal-network-title").textContent = `配置Overlay网络组 [${nid}]`;
        $("net-modal-tabs").classList.add("hidden");
        $("input-net-id").value = nid;
        $("input-net-id").disabled = true;
        $("input-net-name").value = rawCfg.name || live?.name || (nid === "default" ? "默认Overlay网络" : nid);
        $("input-net-ula").value = rawCfg.ula_subnet || "";
        $("input-net-token").value = rawCfg.token || "";
        $("input-net-token").type = "password";
        $("btn-toggle-net-tok-vis").textContent = "显示";
        $("input-net-enabled").checked = rawCfg.enabled !== false;
        $("btn-delete-net").classList.toggle("hidden", nid === "default");
        if (govTabsWrap) {
          govTabsWrap.querySelectorAll("button").forEach((b) => {
            b.disabled = true;
          });
        }
        setNetModalGovernanceMode(curGov, curGov === "psk" && appState.mode !== "stopped");
      } else {
        appState.editingNetworkId = null;
        $("modal-network-title").textContent = "创建Overlay网络组";
        $("net-modal-tabs").classList.remove("hidden");
        $("form-network-group").reset();
        $("input-net-id").disabled = false;
        $("input-net-enabled").checked = true;
        $("input-net-token").type = "password";
        $("btn-toggle-net-tok-vis").textContent = "显示";
        $("btn-delete-net").classList.add("hidden");
        if (govTabsWrap) {
          govTabsWrap.querySelectorAll("button").forEach((b) => {
            b.disabled = false;
          });
        }
        setNetModalGovernanceMode("ledger", false);
        $("input-net-id").focus();
      }
      $("input-net-id").dispatchEvent(new Event("input"));
    }

    function closeNetworkModal() {
      $("modal-network").classList.add("hidden");
    }

    function openQuickPeerModal(opts = {}) {
      const editAlias = opts.editAlias || null;
      const defaultNet =
        opts.networkId && opts.networkId !== "__all__"
          ? opts.networkId
          : appState.selectedNetworkId !== "__all__"
          ? appState.selectedNetworkId
          : "default";

      appState.quickPeerEditingAlias = editAlias;
      $("modal-quick-peer").classList.remove("hidden");
      populateNetworkSelectOptions($("qp-network"), defaultNet);

      if (editAlias && appState.config.peers?.[editAlias]) {
        const pcfg = appState.config.peers[editAlias];
        $("modal-qp-title").textContent = `编辑对等节点 [${editAlias}]`;
        $("qp-alias").value = editAlias;
        $("qp-network").value = normalizeNetworkId(pcfg.network || "default");
        $("qp-id").value = pcfg.ticket || pcfg.id || "";
        $("qp-routes").value = (pcfg.routes || []).join(", ");
        $("qp-addrs").value = (pcfg.direct_addrs || []).join(", ");
        $("qp-id").dispatchEvent(new Event("input"));
        $("qp-alias").dispatchEvent(new Event("input"));
      } else {
        $("modal-qp-title").textContent = opts.prefillId
          ? `固化同组节点至通讯录`
          : "添加对等节点";
        $("form-quick-peer").reset();
        populateNetworkSelectOptions($("qp-network"), defaultNet);
        $("qp-alias").value = opts.prefillAlias || "";
        $("qp-id").value = opts.prefillId || "";
        $("qp-domain-hint").className = "field-feedback";
        $("qp-domain-hint").textContent = "保存后可通过 <别名>.xlink 直接访问该节点";
        $("qp-ticket-hint").className = "field-feedback";
        $("qp-ticket-hint").textContent = "支持纯公钥无中心DHT/Pkarr寻址或带Underlay坐标的离线凭证";
        if (opts.prefillAlias) $("qp-alias").dispatchEvent(new Event("input"));
        if (opts.prefillId) $("qp-id").dispatchEvent(new Event("input"));
        $("qp-alias").focus();
      }
    }

    function closeQuickPeerModal() {
      $("modal-quick-peer").classList.add("hidden");
    }

    function renderIssuedGrantsList(net) {
      const wrap = $("ginv-issued-wrap");
      const listEl = $("ginv-issued-list");
      const cntEl = $("ginv-issued-count");
      if (!wrap || !listEl || !cntEl) return;
      const grants = net?.issued_grants || [];
      if (!grants.length) {
        wrap.classList.add("hidden");
        listEl.innerHTML = "";
        return;
      }
      wrap.classList.remove("hidden");
      cntEl.textContent = String(grants.length);
      listEl.innerHTML = grants
        .map((g) => {
          const shortGid = g.grant_id.slice(0, 10);
          const kindLabel = g.bound_peer_id ? "定向通行证" : "限时邀请码";
          const targetChip = g.assigned_alias
            ? `<code class="mini-chip mono-chip">${escapeHtml(g.assigned_alias)}</code>`
            : g.bound_peer_id
            ? `<code class="mini-chip mono-chip">${escapeHtml(shortId(g.bound_peer_id))}</code>`
            : "";
          let stateTag = `<span class="tag tag-ok">有效</span>`;
          if (g.revoked) {
            stateTag = `<span class="tag tag-err">已作废</span>`;
          } else if (g.expired) {
            stateTag = `<span class="tag tag-warn">已过期</span>`;
          }
          const revokeBtn = !g.revoked
            ? `<button type="button" class="btn btn-danger-outline btn-xs" data-revoke-grant-net="${escapeHtml(net.id)}" data-revoke-grant-id="${escapeHtml(g.grant_id)}">作废</button>`
            : "";
          return `
            <div class="gov-grant-row">
              <div class="gov-grant-meta">
                ${stateTag}
                <span>${kindLabel}</span>
                <code class="mini-chip mono-chip">#${escapeHtml(shortGid)}</code>
                ${targetChip}
              </div>
              ${revokeBtn}
            </div>
          `;
        })
        .join("");
    }

    async function refreshGroupInviteOutput() {
      const nid = appState.inviteModalNetworkId || "default";
      const nets = buildOverlayNetworksViewModel(appState.config, appState.status);
      const net = nets.find((n) => n.id === nid);
      const isLedger = net?.governance === "ledger" || net?.auth_mode === "ledger";
      const outBox = $("output-ginv-code");
      if (!outBox) return;

      if (isLedger && appState.inviteGrantMode === "targeted") {
        const peerRaw = $("input-ginv-peer").value.trim();
        if (!peerRaw) {
          outBox.value = "";
          outBox.placeholder = "请先在上方粘贴受邀设备的52位公钥或xlk1:凭证，再点击重新签发或复制邀请码";
          return;
        }
      }

      const boundPeer =
        isLedger && appState.inviteGrantMode === "targeted"
          ? $("input-ginv-peer").value.trim() || null
          : null;
      const assignedAlias =
        isLedger && appState.inviteGrantMode === "targeted"
          ? $("input-ginv-alias").value.trim() || null
          : null;
      const ttlSecs =
        isLedger && appState.inviteGrantMode === "timed"
          ? Number(appState.inviteTtlSecs) || 86400
          : 0;

      try {
        const code = await invokeCmd("gui_export_network_invite", {
          networkId: nid,
          boundPeer,
          assignedAlias,
          ttlSecs,
        });
        outBox.value = code;
        const freshSnap = await invokeCmd("gui_bootstrap");
        applyBootstrapPayload(freshSnap);
        const freshNets = buildOverlayNetworksViewModel(appState.config, appState.status);
        renderIssuedGrantsList(freshNets.find((n) => n.id === nid));
      } catch (err) {
        outBox.value = "";
        showToast(String(err));
      }
    }

    function syncInviteModalModeUI(isLedger) {
      document.querySelectorAll("[data-ginv-mode]").forEach((b) =>
        b.classList.toggle("is-active", b.dataset.ginvMode === appState.inviteGrantMode)
      );
      document.querySelectorAll("[data-ginv-ttl]").forEach((b) =>
        b.classList.toggle("is-active", Number(b.dataset.ginvTtl) === appState.inviteTtlSecs)
      );
      $("ginv-ledger-controls").classList.toggle("hidden", !isLedger);
      $("ginv-timed-panel").classList.toggle("hidden", appState.inviteGrantMode !== "timed");
      $("ginv-targeted-panel").classList.toggle(
        "hidden",
        appState.inviteGrantMode !== "targeted"
      );
      $("ginv-code-prefix").textContent = isLedger ? "xlknet2" : "xlknet1";
      $("modal-ginv-mode-tag").textContent = isLedger ? "群主托管" : "共享PSK";
      $("modal-ginv-mode-tag").className = isLedger ? "tag tag-ok" : "tag";
    }

    async function openGroupInviteModal(networkId) {
      const nid = networkId && networkId !== "__all__" ? networkId : "default";
      const nets = buildOverlayNetworksViewModel(appState.config, appState.status);
      const net = nets.find((n) => n.id === nid);
      const isLedger = net?.governance === "ledger" || net?.auth_mode === "ledger";
      if (isLedger && net?.can_invite === false) {
        showToast("当前节点为普通成员，仅群主或管理员可签发入组邀请凭证");
        return;
      }

      appState.inviteModalNetworkId = nid;
      appState.inviteGrantMode = "timed";
      appState.inviteTtlSecs = 86400;
      $("input-ginv-peer").value = "";
      $("input-ginv-alias").value = "";
      $("output-ginv-code").value = "";
      $("modal-ginv-title").textContent = `签发 [${net?.name || nid}] 入组凭证`;
      $("modal-ginv-net-badge").textContent = nid;
      syncInviteModalModeUI(isLedger);
      renderIssuedGrantsList(net);
      $("modal-group-invite").classList.remove("hidden");
      await refreshGroupInviteOutput();
    }

    function closeGroupInviteModal() {
      $("modal-group-invite").classList.add("hidden");
    }

    async function copyNetworkInviteCode(networkId) {
      await openGroupInviteModal(networkId);
    }

    async function deletePeerByAlias(alias) {
      const nextCfg = structuredClone(appState.config);
      if (!nextCfg.peers?.[alias]) return;
      delete nextCfg.peers[alias];
      if (nextCfg.socks5?.default_peer === alias) {
        nextCfg.socks5.default_peer = null;
      }
      try {
        const payload = await invokeCmd("gui_apply_config", { config: nextCfg });
        applyBootstrapPayload(payload);
        showToast(`已移除对等节点 [${alias}]`);
      } catch (err) {
        showToast(String(err));
      }
    }

    function jumpToQuickDiagAction(peerKey, actionBtnId) {
      switchMainView("diagnostics");
      const sel = $("select-diag-peer");
      const hasOption = Array.from(sel.options).some((o) => o.value === peerKey);
      if (hasOption) {
        sel.value = peerKey;
        $("input-diag-adhoc").classList.add("hidden");
      } else {
        sel.value = "__adhoc__";
        $("input-diag-adhoc").classList.remove("hidden");
        $("input-diag-adhoc").value = peerKey;
      }
      $(actionBtnId).click();
    }

    function gotoUlaSettings() {
      switchMainView("settings");
      const engineSubTab = document.querySelector('[data-settings-sub="engine-config"]');
      if (engineSubTab && !engineSubTab.classList.contains("is-active")) {
        engineSubTab.click();
      }
      const toggle = $("set-virtual-dns");
      if (toggle && typeof toggle.focus === "function") {
        toggle.focus();
      }
    }

    async function triggerNativeUlaElevation() {
      if (appState.elevateInFlight) return;
      appState.elevateInFlight = true;
      const settingsBtn = $("btn-elevate-vdns");
      if (settingsBtn) {
        settingsBtn.disabled = true;
        settingsBtn.textContent = "等待系统授权...";
      }
      renderOverview();

      try {
        const payload = await invokeCmd("gui_elevate_native_daemon");
        appState.elevateInFlight = false;
        applyBootstrapPayload(payload);
        if (payload.status?.virtual_dns?.active) {
          showToast("已启用*.xlink纯IPv6原生域名直通");
        } else {
          showToast("系统服务已重启，请检查原生域名直通状态");
        }
      } catch (err) {
        appState.elevateInFlight = false;
        try {
          const snap = await invokeCmd("gui_bootstrap");
          applyBootstrapPayload(snap);
        } catch (_) {
          renderOverview();
        }
        showToast(String(err));
      } finally {
        appState.elevateInFlight = false;
        if (settingsBtn) {
          settingsBtn.disabled = false;
          settingsBtn.textContent = "授权启用直通";
        }
        renderOverview();
        renderVirtualDnsStatusBar();
      }
    }

    const vdnsTopBadge = $("ov-vdns-badge");
    if (vdnsTopBadge) {
      vdnsTopBadge.addEventListener("click", () => {
        const vd = appState.status?.virtual_dns;
        if (vd?.enabled && vd?.privilege_required) {
          triggerNativeUlaElevation();
        } else {
          gotoUlaSettings();
        }
      });
    }

    //首页左栏Overlay网络组列表事件代理
    $("ov-network-list").addEventListener("click", (e) => {
      const addBtn = e.target.closest("[data-net-add-peer]");
      if (addBtn) {
        e.stopPropagation();
        openQuickPeerModal({ networkId: addBtn.dataset.netAddPeer });
        return;
      }
      const invBtn = e.target.closest("[data-net-invite]");
      if (invBtn) {
        e.stopPropagation();
        copyNetworkInviteCode(invBtn.dataset.netInvite);
        return;
      }
      const editBtn = e.target.closest("[data-net-edit]");
      if (editBtn) {
        e.stopPropagation();
        openNetworkModal("create", editBtn.dataset.netEdit);
        return;
      }
      const card = e.target.closest("[data-select-net]");
      if (card) {
        appState.selectedNetworkId = card.dataset.selectNet;
        renderOverview();
      }
    });

    //首页顶栏按钮
    $("btn-open-create-net").addEventListener("click", () => openNetworkModal("create"));
    $("btn-open-join-net").addEventListener("click", () => openNetworkModal("join"));
    $("btn-topo-add-peer").addEventListener("click", () => openQuickPeerModal());
    $("btn-topo-copy-invite").addEventListener("click", () => {
      const targetNet =
        appState.selectedNetworkId !== "__all__"
          ? appState.selectedNetworkId
          : appState.selectedTopoTarget?.networkId || "default";
      copyNetworkInviteCode(targetNet);
    });
    $("btn-topo-edit-net").addEventListener("click", () => {
      const targetNet =
        appState.selectedNetworkId !== "__all__"
          ? appState.selectedNetworkId
          : appState.selectedTopoTarget?.networkId || "default";
      openNetworkModal("create", targetNet);
    });

    //全局data-copy-val一键复制(覆盖顶栏摘要条地址与拓扑卡片内所有端点芯片)
    document.addEventListener("click", (e) => {
      const copyEl = e.target.closest("[data-copy-val]");
      if (!copyEl) return;
      const val = copyEl.dataset.copyVal;
      if (!val) return;
      e.stopPropagation();
      copyText(val, copyEl.dataset.copyLabel || "地址");
    });

    //首页拓扑画布与底栏检查器事件代理
    $("topo-nodes-layer").addEventListener("click", (e) => {
      if (appState.suppressNextTopoClick) {
        appState.suppressNextTopoClick = false;
        return;
      }
      const copyBtn = e.target.closest("[data-copy-val]");
      if (copyBtn) {
        return;
      }
      const domainBtn = e.target.closest("[data-copy-domain]");
      if (domainBtn) {
        e.stopPropagation();
        copyText(domainBtn.dataset.copyDomain, "虚拟FQDN域名");
        return;
      }
      const invBtn = e.target.closest("[data-net-invite]");
      if (invBtn) {
        e.stopPropagation();
        copyNetworkInviteCode(invBtn.dataset.netInvite);
        return;
      }
      const editNetBtn = e.target.closest("[data-net-edit]");
      if (editNetBtn) {
        e.stopPropagation();
        openNetworkModal("create", editNetBtn.dataset.netEdit);
        return;
      }
      const zoneAddBtn = e.target.closest("[data-zone-add-peer]");
      if (zoneAddBtn) {
        const znid = zoneAddBtn.dataset.zoneAddPeer;
        const nets = buildOverlayNetworksViewModel(appState.config, appState.status);
        const znet = nets.find((n) => n.id === znid);
        if (znet && (znet.governance === "ledger" || znet.auth_mode === "ledger")) {
          openGroupInviteModal(znid);
        } else {
          openQuickPeerModal({ networkId: znid });
        }
        return;
      }
      const peerCard = e.target.closest("[data-topo-peer]");
      if (peerCard) {
        appState.selectedTopoTarget = {
          kind: "peer",
          alias: peerCard.dataset.topoPeer,
          networkId: peerCard.dataset.topoNet,
        };
        renderOverview();
        return;
      }
      const localCard = e.target.closest("[data-select-local]");
      if (localCard) {
        appState.selectedTopoTarget = { kind: "local" };
        renderOverview();
      }
    });

    $("topo-inspector-bar").addEventListener("click", (e) => {
      const domainBtn = e.target.closest("[data-copy-domain]");
      if (domainBtn) {
        copyText(domainBtn.dataset.copyDomain, "虚拟FQDN域名");
        return;
      }
      const ulaBtn = e.target.closest("[data-copy-ula]");
      if (ulaBtn) {
        copyText(ulaBtn.dataset.copyUla, "节点ULA IPv6地址");
        return;
      }
      if (e.target.closest("[data-insp-copy-ticket]")) {
        copyText(appState.status?.ticket, "本机连接凭证");
        return;
      }
      if (e.target.closest("[data-insp-open-create-net]")) {
        openNetworkModal("create");
        return;
      }
      if (e.target.closest("[data-insp-elevate-ula]")) {
        triggerNativeUlaElevation();
        return;
      }
      if (e.target.closest("[data-insp-goto-settings]")) {
        gotoUlaSettings();
        return;
      }
      const adoptBtn = e.target.closest("[data-adopt-alias]");
      if (adoptBtn) {
        openQuickPeerModal({
          networkId: adoptBtn.dataset.adoptNet,
          prefillAlias: adoptBtn.dataset.adoptAlias,
          prefillId: adoptBtn.dataset.adoptId,
        });
        return;
      }
      const pingBtn = e.target.closest("[data-quick-ping]");
      if (pingBtn) {
        jumpToQuickDiagAction(pingBtn.dataset.quickPing, "btn-run-ping");
        return;
      }
      const benchBtn = e.target.closest("[data-quick-bench]");
      if (benchBtn) {
        jumpToQuickDiagAction(benchBtn.dataset.quickBench, "btn-run-bench");
        return;
      }
      const fwdBtn = e.target.closest("[data-insp-port-fwd]");
      if (fwdBtn) {
        switchMainView("peers");
        document.querySelector('[data-subview="port-mappings"]').click();
        $("select-map-peer").value = fwdBtn.dataset.inspPortFwd;
        $("input-map-listen").focus();
        return;
      }
      const editPeerBtn = e.target.closest("[data-qp-edit]");
      if (editPeerBtn) {
        openQuickPeerModal({ editAlias: editPeerBtn.dataset.qpEdit });
        return;
      }
      const setRoleBtn = e.target.closest("[data-gov-set-role]");
      if (setRoleBtn) {
        const gnid = setRoleBtn.dataset.govNet;
        const gpeer = setRoleBtn.dataset.govPeer;
        const galias = setRoleBtn.dataset.govAlias;
        const grole = setRoleBtn.dataset.govSetRole;
        setRoleBtn.disabled = true;
        invokeCmd("gui_group_set_role", {
          networkId: gnid,
          targetPeer: gpeer,
          alias: galias || null,
          role: grole,
        })
          .then((payload) => {
            applyBootstrapPayload(payload);
            const rName =
              grole === "owner" ? "联合群主" : grole === "admin" ? "管理员" : "普通成员";
            showToast(`已将节点 [${galias}] 设为${rName}`);
          })
          .catch((err) => showToast(String(err)))
          .finally(() => {
            setRoleBtn.disabled = false;
          });
        return;
      }
      const kickBtn = e.target.closest("[data-gov-kick-peer]");
      if (kickBtn) {
        const knid = kickBtn.dataset.govKickNet;
        const kpeer = kickBtn.dataset.govKickPeer;
        const kalias = kickBtn.dataset.govKickAlias;
        kickBtn.disabled = true;
        invokeCmd("gui_group_kick_member", {
          networkId: knid,
          targetPeer: kpeer,
          reason: null,
        })
          .then((payload) => {
            applyBootstrapPayload(payload);
            showToast(`已移出并吊销节点 [${kalias}]`);
          })
          .catch((err) => showToast(String(err)))
          .finally(() => {
            kickBtn.disabled = false;
          });
        return;
      }
      const delPeerBtn = e.target.closest("[data-qp-delete]");
      if (delPeerBtn) {
        deletePeerByAlias(delPeerBtn.dataset.qpDelete);
      }
    });

    //Overlay网络组弹窗交互
    document.querySelectorAll("[data-net-tab]").forEach((btn) => {
      btn.addEventListener("click", () => switchNetModalTab(btn.dataset.netTab));
    });
    document.querySelectorAll("[data-net-gov]").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (btn.disabled) return;
        setNetModalGovernanceMode(btn.dataset.netGov, false);
      });
    });
    $("btn-upgrade-net-ledger").addEventListener("click", async () => {
      const nid = appState.editingNetworkId;
      if (!nid) return;
      const btn = $("btn-upgrade-net-ledger");
      btn.disabled = true;
      try {
        const payload = await invokeCmd("gui_group_upgrade_ledger", { networkId: nid });
        applyBootstrapPayload(payload);
        closeNetworkModal();
        showToast(`网络组 [${nid}] 已升级为群主签名账本托管`);
      } catch (err) {
        showToast(String(err));
      } finally {
        btn.disabled = false;
      }
    });

    //入组邀请凭证签发及作废管理弹窗交互
    $("btn-close-ginv-x").addEventListener("click", closeGroupInviteModal);
    $("btn-close-ginv-footer").addEventListener("click", closeGroupInviteModal);
    $("modal-group-invite").addEventListener("click", (e) => {
      if (e.target === $("modal-group-invite")) closeGroupInviteModal();
    });
    document.querySelectorAll("[data-ginv-mode]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        appState.inviteGrantMode = btn.dataset.ginvMode;
        syncInviteModalModeUI(true);
        if (appState.inviteGrantMode === "timed") {
          await refreshGroupInviteOutput();
        } else {
          $("output-ginv-code").value = "";
          $("input-ginv-peer").focus();
        }
      });
    });
    document.querySelectorAll("[data-ginv-ttl]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        appState.inviteTtlSecs = Number(btn.dataset.ginvTtl) || 86400;
        syncInviteModalModeUI(true);
        await refreshGroupInviteOutput();
      });
    });
    $("btn-reissue-ginv").addEventListener("click", async () => {
      await refreshGroupInviteOutput();
    });
    $("btn-copy-ginv").addEventListener("click", async () => {
      if (!$("output-ginv-code").value.trim()) {
        await refreshGroupInviteOutput();
      }
      const code = $("output-ginv-code").value.trim();
      if (code) {
        await copyText(code, "入组邀请凭证");
      }
    });
    $("ginv-issued-list").addEventListener("click", async (e) => {
      const revBtn = e.target.closest("[data-revoke-grant-id]");
      if (!revBtn) return;
      const nid = revBtn.dataset.revokeGrantNet;
      const gid = revBtn.dataset.revokeGrantId;
      revBtn.disabled = true;
      try {
        const payload = await invokeCmd("gui_group_revoke_grant", {
          networkId: nid,
          grantId: gid,
        });
        applyBootstrapPayload(payload);
        const freshNets = buildOverlayNetworksViewModel(appState.config, appState.status);
        renderIssuedGrantsList(freshNets.find((n) => n.id === nid));
        showToast("已作废该入组邀请通行证并同步全组");
      } catch (err) {
        showToast(String(err));
      } finally {
        revBtn.disabled = false;
      }
    });
    $("btn-close-net-x").addEventListener("click", closeNetworkModal);
    $("btn-cancel-net").addEventListener("click", closeNetworkModal);
    $("btn-cancel-join-net").addEventListener("click", closeNetworkModal);
    $("modal-network").addEventListener("click", (e) => {
      if (e.target === $("modal-network")) closeNetworkModal();
    });

    $("input-net-id").addEventListener("input", () => {
      const slug = normalizeNetworkId($("input-net-id").value);
      const zone = slug === "default" ? "*.xlink" : `*.${slug}.xlink`;
      $("hint-net-dns-preview").textContent = `组专属DNS域: ${zone}，组内节点同时兼容 <别名>.xlink`;
    });

    $("btn-gen-net-ula").addEventListener("click", async () => {
      try {
        const sub = await invokeCmd("gui_generate_ula_subnet");
        $("input-net-ula").value = sub;
      } catch (err) {
        showToast(String(err));
      }
    });

    $("btn-toggle-net-tok-vis").addEventListener("click", () => {
      const inp = $("input-net-token");
      const isPwd = inp.type === "password";
      inp.type = isPwd ? "text" : "password";
      $("btn-toggle-net-tok-vis").textContent = isPwd ? "隐藏" : "显示";
    });

    $("btn-gen-net-token").addEventListener("click", async () => {
      const tok = await invokeCmd("gui_generate_token");
      $("input-net-token").value = tok;
      $("input-net-token").type = "text";
      $("btn-toggle-net-tok-vis").textContent = "隐藏";
    });

    $("form-network-group").addEventListener("submit", async (e) => {
      e.preventDefault();
      const nid = normalizeNetworkId(appState.editingNetworkId || $("input-net-id").value);
      const dispName = $("input-net-name").value.trim() || nid;
      const ulaVal = $("input-net-ula").value.trim();
      const tokVal = $("input-net-token").value.trim();
      const enabled = $("input-net-enabled").checked;

      const nextCfg = structuredClone(appState.config);
      nextCfg.networks = nextCfg.networks || {};
      const prevNet = nextCfg.networks[nid] || {};
      const govMode = appState.editingNetworkId
        ? prevNet.governance || "psk"
        : appState.netModalGovMode;
      nextCfg.networks[nid] = {
        name: dispName,
        ula_subnet: ulaVal || null,
        token: govMode === "ledger" ? prevNet.token || null : tokVal || null,
        enabled,
        governance: govMode,
        genesis_hash: prevNet.genesis_hash || null,
      };

      const btn = $("btn-save-net");
      btn.disabled = true;
      try {
        const payload = await invokeCmd("gui_apply_config", { config: nextCfg });
        appState.selectedNetworkId = nid;
        applyBootstrapPayload(payload);
        closeNetworkModal();
        showToast(`Overlay网络组 [${dispName}] 已保存生效`);
      } catch (err) {
        showToast(String(err));
      } finally {
        btn.disabled = false;
      }
    });

    $("btn-delete-net").addEventListener("click", async () => {
      const nid = appState.editingNetworkId;
      if (!nid || nid === "default") return;
      const nextCfg = structuredClone(appState.config);
      if (nextCfg.networks) {
        delete nextCfg.networks[nid];
      }
      //将该网络组下的已配置节点平滑迁回default网络组，避免误删节点凭证
      Object.values(nextCfg.peers || {}).forEach((p) => {
        if (normalizeNetworkId(p.network || "default") === nid) {
          p.network = "default";
        }
      });
      try {
        const payload = await invokeCmd("gui_apply_config", { config: nextCfg });
        appState.selectedNetworkId = "__all__";
        applyBootstrapPayload(payload);
        closeNetworkModal();
        showToast(`已移除网络组 [${nid}]，组内节点已迁回默认网络组`);
      } catch (err) {
        showToast(String(err));
      }
    });

    $("input-net-invite").addEventListener("input", async () => {
      const raw = $("input-net-invite").value.trim();
      const hint = $("hint-net-invite-preview");
      if (!raw) {
        hint.className = "field-feedback";
        hint.textContent = "自动导入网络组名称、PSK鉴权密钥与引导对等节点";
        return;
      }
      try {
        const prev = await invokeCmd("gui_inspect_network_invite", { invite: raw });
        hint.className = "field-feedback is-ok mapping-preview-flow";
        const govChip =
          prev.governance === "ledger"
            ? `<span class="tag tag-ok">群主签名账本</span>`
            : `<span class="tag">共享密钥PSK</span>`;
        const bindChip = prev.bound_peer_id
          ? `<span class="mini-chip">定向绑定设备</span>`
          : prev.governance === "ledger"
          ? `<span class="mini-chip">限时签名通行证</span>`
          : "";
        const bootCntChip =
          prev.bootstrap_count > 1
            ? `<span class="mini-chip">${prev.bootstrap_count}个引导节点</span>`
            : "";
        hint.innerHTML = `<span>已解析网络组</span><strong>${escapeHtml(prev.network_name)}</strong><code class="mini-chip mono-chip">${escapeHtml(prev.network_id)}</code>${govChip}${bindChip}<span>主引导</span><code>${escapeHtml(prev.bootstrap_alias)}</code><code class="mini-chip mono-chip">${escapeHtml(prev.bootstrap_short_id)}</code>${bootCntChip}`;
      } catch (err) {
        hint.className = "field-feedback is-err";
        hint.textContent = String(err);
      }
    });

    $("form-join-network").addEventListener("submit", async (e) => {
      e.preventDefault();
      const raw = $("input-net-invite").value.trim();
      if (!raw) return;
      const btn = $("btn-submit-join-net");
      btn.disabled = true;
      try {
        const payload = await invokeCmd("gui_join_network_invite", { invite: raw });
        applyBootstrapPayload(payload);
        closeNetworkModal();
        showToast("已导入并加入Overlay网络组");
      } catch (err) {
        showToast(String(err));
      } finally {
        btn.disabled = false;
      }
    });

    //首页直达快速节点添加/编辑弹窗交互
    $("btn-close-qp-x").addEventListener("click", closeQuickPeerModal);
    $("btn-cancel-qp").addEventListener("click", closeQuickPeerModal);
    $("modal-quick-peer").addEventListener("click", (e) => {
      if (e.target === $("modal-quick-peer")) closeQuickPeerModal();
    });

    $("qp-alias").addEventListener("input", () => {
      const val = $("qp-alias").value.trim().toLowerCase();
      const nid = $("qp-network").value || "default";
      const hint = $("qp-domain-hint");
      if (!val) {
        hint.className = "field-feedback";
        hint.textContent = "保存后可通过 <别名>.xlink 直接访问该节点";
      } else if (!/^[a-z0-9_-]+$/.test(val)) {
        hint.className = "field-feedback is-err";
        hint.textContent = "节点别名仅建议使用字母、数字、连字符或下划线";
      } else {
        hint.className = "field-feedback is-ok";
        hint.textContent =
          nid === "default"
            ? `虚拟FQDN: ${val}.xlink`
            : `虚拟FQDN: ${val}.xlink 与 ${val}.${nid}.xlink`;
      }
    });
    $("qp-network").addEventListener("change", () =>
      $("qp-alias").dispatchEvent(new Event("input"))
    );

    $("qp-id").addEventListener("input", async () => {
      const raw = $("qp-id").value.trim();
      const hint = $("qp-ticket-hint");
      if (!raw) {
        hint.className = "field-feedback";
        hint.textContent = "支持纯公钥无中心DHT/Pkarr寻址或带Underlay坐标的离线凭证";
        return;
      }
      try {
        const res = await invokeCmd("gui_inspect_peer_input", { input: raw });
        hint.className = "field-feedback is-ok";
        hint.textContent = res.is_ticket
          ? `有效xlk1凭证: 公钥短码 ${res.short_id}，含${res.direct_addrs.length}个Underlay端点`
          : `有效Ed25519公钥，短码 ${res.short_id}，将通过DHT与Pkarr寻址`;
      } catch (err) {
        hint.className = "field-feedback is-err";
        hint.textContent = String(err);
      }
    });

    $("form-quick-peer").addEventListener("submit", async (e) => {
      e.preventDefault();
      const alias = $("qp-alias").value.trim();
      const rawId = $("qp-id").value.trim();
      const nid = normalizeNetworkId($("qp-network").value || "default");
      if (!alias || !rawId) return;

      const nextCfg = structuredClone(appState.config);
      nextCfg.peers = nextCfg.peers || {};
      if (appState.quickPeerEditingAlias && appState.quickPeerEditingAlias !== alias) {
        delete nextCfg.peers[appState.quickPeerEditingAlias];
      }
      const existing = nextCfg.peers[alias] || {
        id: null,
        ticket: null,
        network: nid,
        direct_addrs: [],
        relay_url: null,
        routes: [],
        forwards: [],
        reverse_forwards: [],
      };
      existing.network = nid;
      if (rawId.startsWith("xlk1:")) {
        existing.ticket = rawId;
        existing.id = null;
      } else {
        existing.id = rawId;
        existing.ticket = null;
      }
      existing.routes = splitCsvOrLines($("qp-routes").value);
      existing.direct_addrs = splitCsvOrLines($("qp-addrs").value);
      nextCfg.peers[alias] = existing;

      const btn = $("btn-save-qp");
      btn.disabled = true;
      try {
        const payload = await invokeCmd("gui_apply_config", { config: nextCfg });
        appState.selectedTopoTarget = { kind: "peer", alias, networkId: nid };
        applyBootstrapPayload(payload);
        closeQuickPeerModal();
        showToast(`节点 [${alias}] 已保存至网络组 [${nid}]`);
      } catch (err) {
        showToast(String(err));
      } finally {
        btn.disabled = false;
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
          hint.textContent = `已识别有效Ed25519节点公钥，短码 ${res.short_id}，将通过DHT与Pkarr寻址`;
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
      const nid = normalizeNetworkId($("select-peer-network").value || "default");
      existing.network = nid;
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
        populateNetworkSelectOptions(
          $("select-peer-network"),
          normalizeNetworkId(pcfg.network || "default")
        );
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

    $("btn-elevate-vdns").addEventListener("click", () => {
      triggerNativeUlaElevation();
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
      if (!tokVal) {
        showToast("共享鉴权密钥不能为空，请填写或点击随机生成");
        $("set-auth-token").focus();
        return;
      }
      nextCfg.security.token = tokVal;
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
    $("btn-settings-open-update").addEventListener("click", () =>
      openUpdateModal({ forceCheck: true, manual: true })
    );
    $("btn-close-update-x").addEventListener("click", () => closeUpdateModal());
    $("btn-close-update-footer").addEventListener("click", () => closeUpdateModal());
    $("modal-update").addEventListener("click", (e) => {
      if (e.target === $("modal-update")) {
        closeUpdateModal();
      }
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        if (appState.updateModalOpen) closeUpdateModal();
        if (!$("modal-network").classList.contains("hidden")) closeNetworkModal();
        if (!$("modal-group-invite").classList.contains("hidden")) closeGroupInviteModal();
        if (!$("modal-quick-peer").classList.contains("hidden")) closeQuickPeerModal();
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
      const picked = normalizeVer(e.target.value);
      appState.userPickedUpdateVersion = picked;
      appState.selectedUpdateVersion = picked;
      renderUpdateModal();
    });

    $("btn-check-update").addEventListener("click", () =>
      triggerUpdateCheck({}, { manual: true })
    );

    $("btn-apply-update").addEventListener("click", async () => {
      if (appState.applyInFlight || isActiveUpdatePipelinePhase(appState.updateInfo?.phase)) {
        return;
      }
      const targetVer = normalizeVer(appState.selectedUpdateVersion);
      appState.applyInFlight = true;
      appState.applyTargetVersion = targetVer;
      if (appState.updateInfo) {
        appState.updateInfo = {
          ...appState.updateInfo,
          error: "",
        };
      }
      renderUpdateModal();
      syncFastUpdatePolling();
      updatePollCoord.invalidateInFlight();
      try {
        const st = await invokeCmd("gui_update_apply", {
          targetVersion: targetVer || null,
        });
        appState.applyInFlight = false;
        applyIncomingUpdateStatus(st);
      } catch (err) {
        appState.applyInFlight = false;
        if (appState.updateModalOpen) {
          renderUpdateModal();
        }
        syncFastUpdatePolling();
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

    const winMinBtn = $("btn-win-min");
    if (winMinBtn) {
      winMinBtn.addEventListener("click", async () => {
        if (window.XlinkTooltip) window.XlinkTooltip.hide();
        try {
          await invokeCmd("gui_window_control", { action: "minimize" });
        } catch (err) {
          showToast(String(err));
        }
      });
    }

    const winMaxBtn = $("btn-win-max");
    if (winMaxBtn) {
      winMaxBtn.addEventListener("click", async () => {
        if (window.XlinkTooltip) window.XlinkTooltip.hide();
        try {
          const isMax = await invokeCmd("gui_window_control", { action: "toggle_maximize" });
          if (typeof isMax === "boolean") {
            syncMaximizedButtonState(isMax);
          }
        } catch (err) {
          showToast(String(err));
        }
      });
    }

    const winCloseBtn = $("btn-win-close");
    if (winCloseBtn) {
      winCloseBtn.addEventListener("click", async () => {
        if (window.XlinkTooltip) window.XlinkTooltip.hide();
        try {
          await invokeCmd("gui_window_control", { action: "close" });
        } catch (err) {
          showToast(String(err));
        }
      });
    }

    let winResizeSyncTimer = null;
    window.addEventListener("resize", () => {
      if (appState.hostOs === "macos") return;
      if (winResizeSyncTimer) clearTimeout(winResizeSyncTimer);
      winResizeSyncTimer = setTimeout(() => {
        winResizeSyncTimer = null;
        refreshWindowMaximizedState();
      }, 120);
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
    appState.hostOs = detectInitialHostOs();
    syncPlatformWindowChrome(appState.hostOs);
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
