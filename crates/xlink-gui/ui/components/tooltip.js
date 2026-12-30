//统一桌面级Tooltip浮层组件：接管全应用data-tooltip提示，彻底禁用系统原生title提示框
(() => {
  "use strict";

  const TOOLTIP_ID = "xlink-tooltip";
  const SHOW_DELAY_MS = 110;
  const WARM_WINDOW_MS = 260;
  const VIEWPORT_PAD = 8;
  const ANCHOR_GAP = 7;

  let tipEl = null;
  let activeAnchor = null;
  let showTimer = null;
  let lastHiddenAt = 0;
  let initialized = false;
  let domObserver = null;

  function ensurePortal() {
    if (tipEl && tipEl.isConnected) return tipEl;
    tipEl = document.getElementById(TOOLTIP_ID);
    if (!tipEl) {
      tipEl = document.createElement("div");
      tipEl.id = TOOLTIP_ID;
      tipEl.className = "ui-tooltip";
      tipEl.setAttribute("role", "tooltip");
      tipEl.setAttribute("aria-hidden", "true");
      document.body.appendChild(tipEl);
    }
    return tipEl;
  }

  //防御性兜底：一旦运行期有任何动态节点遗留原生title属性或SVG<title>，立即剥离并迁入data-tooltip(保留iframe无障碍框架标题与alternate样式表)
  function stripNativeTitleOnElement(el) {
    if (!el || el.nodeType !== 1) return;
    const tag = el.tagName ? el.tagName.toLowerCase() : "";
    if (tag === "title") {
      if (!el.closest("head")) {
        const parent = el.parentElement;
        const txt = (el.textContent || "").trim();
        if (parent && txt && !parent.hasAttribute("data-tooltip")) {
          parent.setAttribute("data-tooltip", txt);
        }
        el.remove();
      }
      return;
    }
    if (tag === "iframe") return;
    if (tag === "link" && (el.getAttribute("rel") || "").toLowerCase().includes("alternate")) {
      return;
    }
    if (el.hasAttribute("title")) {
      const legacy = (el.getAttribute("title") || "").trim();
      el.removeAttribute("title");
      if (legacy && !el.hasAttribute("data-tooltip")) {
        el.setAttribute("data-tooltip", legacy);
      }
    }
  }

  function sanitizeSubtree(root) {
    const scope = root || document;
    if (scope.nodeType === 1) {
      stripNativeTitleOnElement(scope);
    }
    if (typeof scope.querySelectorAll === "function") {
      scope.querySelectorAll("[title], svg title, body title").forEach(stripNativeTitleOnElement);
    }
  }

  function shouldSuppressForOverflow(anchor) {
    if (anchor.getAttribute("data-tooltip-overflow") !== "1") return false;
    return (
      anchor.scrollWidth <= anchor.clientWidth + 1 &&
      anchor.scrollHeight <= anchor.clientHeight + 1
    );
  }

  function positionTooltip(anchor) {
    const el = ensurePortal();
    const rect = anchor.getBoundingClientRect();
    if (rect.width === 0 && rect.height === 0) {
      hide();
      return;
    }

    const tipWidth = el.offsetWidth;
    const tipHeight = el.offsetHeight;
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const preferred = (anchor.getAttribute("data-tooltip-pos") || "top").toLowerCase();

    let placement = preferred;
    let top = 0;
    let left = rect.left + rect.width / 2 - tipWidth / 2;

    if (preferred === "bottom") {
      top = rect.bottom + ANCHOR_GAP;
      if (top + tipHeight > vh - VIEWPORT_PAD && rect.top - ANCHOR_GAP - tipHeight >= VIEWPORT_PAD) {
        placement = "top";
        top = rect.top - ANCHOR_GAP - tipHeight;
      }
    } else if (preferred === "left") {
      left = rect.left - ANCHOR_GAP - tipWidth;
      top = rect.top + rect.height / 2 - tipHeight / 2;
      if (left < VIEWPORT_PAD) {
        placement = "right";
        left = rect.right + ANCHOR_GAP;
      }
    } else if (preferred === "right") {
      left = rect.right + ANCHOR_GAP;
      top = rect.top + rect.height / 2 - tipHeight / 2;
      if (left + tipWidth > vw - VIEWPORT_PAD) {
        placement = "left";
        left = rect.left - ANCHOR_GAP - tipWidth;
      }
    } else {
      placement = "top";
      top = rect.top - ANCHOR_GAP - tipHeight;
      if (top < VIEWPORT_PAD) {
        placement = "bottom";
        top = rect.bottom + ANCHOR_GAP;
      }
    }

    left = Math.max(VIEWPORT_PAD, Math.min(left, vw - tipWidth - VIEWPORT_PAD));
    top = Math.max(VIEWPORT_PAD, Math.min(top, vh - tipHeight - VIEWPORT_PAD));

    el.dataset.placement = placement;
    el.style.left = `${Math.round(left)}px`;
    el.style.top = `${Math.round(top)}px`;
  }

  function showForAnchor(anchor) {
    if (!anchor || !anchor.isConnected) return;
    const text = (anchor.getAttribute("data-tooltip") || "").trim();
    if (!text || shouldSuppressForOverflow(anchor)) {
      hide();
      return;
    }

    const el = ensurePortal();
    if (activeAnchor && activeAnchor !== anchor) {
      activeAnchor.removeAttribute("aria-describedby");
    }
    activeAnchor = anchor;

    el.textContent = text;
    el.classList.toggle("is-mono", anchor.getAttribute("data-tooltip-mono") === "1");
    el.setAttribute("aria-hidden", "false");
    anchor.setAttribute("aria-describedby", TOOLTIP_ID);

    positionTooltip(anchor);
    el.classList.add("is-visible");
  }

  function scheduleShow(anchor) {
    clearTimeout(showTimer);
    const text = (anchor.getAttribute("data-tooltip") || "").trim();
    if (!text || shouldSuppressForOverflow(anchor)) {
      hide();
      return;
    }
    const isWarm = activeAnchor !== null || Date.now() - lastHiddenAt < WARM_WINDOW_MS;
    if (isWarm) {
      showForAnchor(anchor);
    } else {
      showTimer = setTimeout(() => showForAnchor(anchor), SHOW_DELAY_MS);
    }
  }

  function hide() {
    clearTimeout(showTimer);
    showTimer = null;
    if (activeAnchor) {
      activeAnchor.removeAttribute("aria-describedby");
      activeAnchor = null;
      lastHiddenAt = Date.now();
    }
    if (tipEl) {
      tipEl.classList.remove("is-visible");
      tipEl.setAttribute("aria-hidden", "true");
    }
  }

  function set(el, text, opts = {}) {
    if (!el || el.nodeType !== 1) return;
    el.removeAttribute("title");
    const clean = String(text || "").trim();
    if (!clean) {
      el.removeAttribute("data-tooltip");
      el.removeAttribute("data-tooltip-mono");
      el.removeAttribute("data-tooltip-pos");
      el.removeAttribute("data-tooltip-overflow");
      if (activeAnchor === el) hide();
      return;
    }
    el.setAttribute("data-tooltip", clean);
    if (opts.mono) {
      el.setAttribute("data-tooltip-mono", "1");
    } else {
      el.removeAttribute("data-tooltip-mono");
    }
    if (opts.pos) {
      el.setAttribute("data-tooltip-pos", opts.pos);
    }
    if (opts.overflowOnly) {
      el.setAttribute("data-tooltip-overflow", "1");
    }
    if (activeAnchor === el && tipEl && tipEl.classList.contains("is-visible")) {
      showForAnchor(el);
    }
  }

  function init() {
    if (initialized) return;
    initialized = true;
    ensurePortal();
    sanitizeSubtree(document);

    document.addEventListener("mouseover", (e) => {
      const target = e.target && e.target.closest ? e.target.closest("[data-tooltip]") : null;
      if (!target) {
        if (activeAnchor) hide();
        return;
      }
      if (target !== activeAnchor) {
        scheduleShow(target);
      }
    });

    document.addEventListener("mouseout", (e) => {
      if (!activeAnchor) return;
      const next = e.relatedTarget;
      if (next && activeAnchor.contains(next)) return;
      const nextTip = next && next.closest ? next.closest("[data-tooltip]") : null;
      if (!nextTip) {
        hide();
      }
    });

    document.addEventListener("focusin", (e) => {
      const target = e.target && e.target.closest ? e.target.closest("[data-tooltip]") : null;
      if (target && typeof target.matches === "function" && target.matches(":focus-visible")) {
        showForAnchor(target);
      }
    });

    document.addEventListener("focusout", () => hide());
    document.addEventListener("pointerdown", () => hide(), true);
    document.addEventListener("scroll", () => hide(), true);
    document.addEventListener("wheel", () => hide(), { passive: true, capture: true });
    window.addEventListener("resize", () => hide());
    window.addEventListener("blur", () => hide());
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") hide();
    });

    domObserver = new MutationObserver((mutations) => {
      for (const m of mutations) {
        if (m.type === "attributes" && m.attributeName === "title") {
          stripNativeTitleOnElement(m.target);
        } else if (m.type === "childList") {
          m.addedNodes.forEach((node) => {
            if (node.nodeType === 1) sanitizeSubtree(node);
          });
        }
      }
      if (activeAnchor && !activeAnchor.isConnected) {
        hide();
      }
    });
    domObserver.observe(document.documentElement, {
      subtree: true,
      childList: true,
      attributes: true,
      attributeFilter: ["title"],
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init, { once: true });
  } else {
    init();
  }

  window.XlinkTooltip = {
    init,
    set,
    hide,
    sanitizeSubtree,
  };
})();
