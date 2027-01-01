//统一SVG矢量图标组件：全部图标共享16x16光学坐标网格、non-scaling-stroke恒定1.5px线宽与中轴居中对齐
(() => {
  "use strict";

  const ICON_PATHS = {
    "external-link": "M4.5 11.5L11.5 4.5M6.25 4.5H11.5V9.75",
    "arrow-right": "M3.25 8H12.75M8.75 4L12.75 8L8.75 12",
    "arrow-up": "M8 12.75V3.25M4 7.25L8 3.25L12 7.25",
    "arrow-down": "M8 3.25V12.75M4 8.75L8 12.75L12 8.75",
    plus: "M8 3.25V12.75M3.25 8H12.75",
    close: "M4.25 4.25L11.75 11.75M11.75 4.25L4.25 11.75",
    refresh: "M13 8A5 5 0 1 1 11.6 4.5M13 2.75V5.5H10.25",
    copy: "M5.75 5.75H12.25V12.25H5.75ZM3.75 10.25H3.25V3.25H10.25V3.75",
    "window-minimize": "M3.5 8H12.5",
    "window-maximize": "M3.75 3.75H12.25V12.25H3.75Z",
    "window-restore": "M3.5 5.75H10.25V12.5H3.5ZM5.75 5.75V3.5H12.5V10.25H10.25",
  };

  const VALID_SIZES = new Set(["xs", "sm", "md"]);

  function svg(name, opts = {}) {
    const d = ICON_PATHS[name];
    if (!d) {
      throw new Error(`未注册的XlinkIcons图标: ${name}`);
    }
    const rawSize = typeof opts === "string" ? opts : opts.size || "sm";
    const size = VALID_SIZES.has(rawSize) ? rawSize : "sm";
    const extraClass = typeof opts === "object" && opts.className ? ` ${opts.className}` : "";
    return `<svg class="ui-icon ui-icon-${size}${extraClass}" viewBox="0 0 16 16" fill="none" aria-hidden="true" focusable="false"><path d="${d}" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" vector-effect="non-scaling-stroke"/></svg>`;
  }

  function hydrateElement(slot) {
    if (!slot || slot.nodeType !== 1) return;
    const name = (slot.getAttribute("data-icon") || "").trim();
    if (!name || !ICON_PATHS[name]) return;
    const size = (slot.getAttribute("data-icon-size") || "sm").trim();
    slot.classList.add("ui-icon-slot");
    slot.setAttribute("aria-hidden", "true");
    slot.innerHTML = svg(name, { size });
  }

  function hydrate(root) {
    const scope = root || document;
    if (scope.nodeType === 1 && scope.hasAttribute("data-icon")) {
      hydrateElement(scope);
    }
    if (typeof scope.querySelectorAll === "function") {
      scope.querySelectorAll("[data-icon]").forEach(hydrateElement);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => hydrate(document), { once: true });
  } else {
    hydrate(document);
  }

  window.XlinkIcons = {
    svg,
    hydrate,
    names: () => Object.keys(ICON_PATHS),
  };
})();
