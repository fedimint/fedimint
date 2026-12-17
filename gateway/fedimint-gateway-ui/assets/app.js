/* ==========================================================================
   Fedimint Gateway — "Node Studio" Client Core
   Zero-dependency vanilla JS: theme, global unit formatting, HTMX error
   interception, diagnostics drawer, modals/drawers, clipboard, BIP39 helper.
   ========================================================================== */
(function () {
  "use strict";

  const THEME_KEY = "fm-gw-theme";
  const UNIT_KEY = "fm-gw-unit";
  const MAX_DIAGNOSTICS = 50;
  // An error that stays on screen is re-rendered by polling. It is only logged
  // again if it wasn't seen for this long.
  const REPEATED_ERROR_MS = 60 * 1000;

  const state = {
    diagnostics: [],
    errorsLastSeen: new Map(),
    gatewayState: null,
    drawerLocked: false,
    pendingConfirm: null,
  };

  /* -------------------- Theme Management -------------------- */
  function getTheme() {
    const attr = document.documentElement.dataset.theme;
    if (attr === "dark" || attr === "light") return attr;
    try {
      const saved = localStorage.getItem(THEME_KEY);
      if (saved === "dark" || saved === "light") return saved;
    } catch (_) {}
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches
      ? "dark"
      : "light";
  }

  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem(THEME_KEY, theme);
    } catch (_) {}
    document.querySelectorAll("[data-theme-toggle]").forEach(function (btn) {
      btn.setAttribute(
        "aria-label",
        theme === "dark" ? "Switch to light theme" : "Switch to dark theme"
      );
      btn.setAttribute(
        "title",
        theme === "dark" ? "Switch to light theme" : "Switch to dark theme"
      );
      const sun = btn.querySelector("[data-icon-sun]");
      const moon = btn.querySelector("[data-icon-moon]");
      if (sun) sun.hidden = theme !== "dark";
      if (moon) moon.hidden = theme === "dark";
    });

    document.querySelectorAll("[data-theme-choice]").forEach(function (card) {
      const active = card.getAttribute("data-theme-choice") === theme;
      card.classList.toggle("active", active);
      card.setAttribute("aria-pressed", active ? "true" : "false");
    });

    // Keep sandboxed mnemonic iframe styled to match active theme
    syncMnemonicTheme(theme);
  }

  function syncMnemonicTheme(theme) {
    const activeTheme = theme || getTheme();
    const iframe = document.getElementById("mnemonic-iframe");
    if (iframe && iframe.src) {
      try {
        const url = new URL(iframe.src, window.location.origin);
        if (url.searchParams.get("theme") !== activeTheme) {
          url.searchParams.set("theme", activeTheme);
          iframe.src = url.toString();
        }
      } catch (_) {}
    }
    const themeInput = document.getElementById("mnemonic-theme-input");
    if (themeInput) themeInput.value = activeTheme;
  }

  function syncSendSubmitState(root) {
    const scope = root || document;
    const marker = scope.querySelector("[data-send-submit-disabled]");
    if (!marker) return;
    const btn = document.getElementById("send-submit-btn");
    if (btn) {
      btn.disabled = marker.getAttribute("data-send-submit-disabled") === "true";
    }
  }

  /* -------------------- Live Amount & Fee Helpers -------------------- */
  function updateMsatHint(input) {
    const targetId = input.getAttribute("data-msat-hint");
    if (!targetId) return;
    const el = document.getElementById(targetId);
    if (!el) return;
    const raw = input.value.trim();
    if (!raw || !/^\d+$/.test(raw)) {
      el.textContent = "1 sat = 1,000 msats";
      return;
    }
    try {
      const msats = BigInt(raw);
      el.textContent = "= " + formatMsats(msats, "sats") + " (" + formatMsats(msats, "btc") + ")";
    } catch (_) {
      el.textContent = "1 sat = 1,000 msats";
    }
  }

  function updateFeePreview(form) {
    if (!form) return;
    const out = form.querySelector("[data-fee-calc-out]");
    if (!out) return;
    const baseInput = form.querySelector('input[name="lightning_base"]');
    const ppmInput = form.querySelector('input[name="lightning_parts_per_million"]');
    const base = Number(baseInput ? baseInput.value : 0);
    const ppm = Number(ppmInput ? ppmInput.value : 0);
    if (!Number.isFinite(base) || !Number.isFinite(ppm) || base < 0 || ppm < 0) {
      out.textContent = "Enter valid non-negative numbers";
      return;
    }
    // Sample 100,000 sat (100,000,000 msat) outgoing payment
    const sampleMsats = 100000000;
    const feeMsats = Math.round(base + (sampleMsats * ppm) / 1000000);
    const pct = (feeMsats / sampleMsats) * 100;
    out.textContent =
      formatMsats(BigInt(feeMsats), getUnit()) + " (" + pct.toFixed(3) + "%)";
  }

  function initInteractiveHelpers(root) {
    const scope = root || document;
    scope.querySelectorAll("[data-msat-hint]").forEach(updateMsatHint);
    scope.querySelectorAll("[data-fee-calc]").forEach(updateFeePreview);
    // Apply any pending smart-paste payload from Command Palette navigation
    applyPendingSmartPaste(scope);
  }

  function applyPendingSmartPaste(scope) {
    try {
      const pendingPay = sessionStorage.getItem("fm-gw-pending-pay");
      if (pendingPay) {
        const input = (scope || document).querySelector("#payment_string");
        if (input) {
          sessionStorage.removeItem("fm-gw-pending-pay");
          input.value = pendingPay;
          input.focus();
          if (window.htmx) {
            window.htmx.trigger(input, "input");
          }
        }
      }
      const pendingInvite = sessionStorage.getItem("fm-gw-pending-invite");
      if (pendingInvite) {
        const tpl = document.getElementById("tpl-connect-federation");
        if (tpl) {
          sessionStorage.removeItem("fm-gw-pending-invite");
          openDrawerFromTemplate("tpl-connect-federation", "Connect a New Federation");
          const ta = document.getElementById("connect-invite-code");
          if (ta) {
            ta.value = pendingInvite;
            ta.focus();
          }
        }
      }
    } catch (_) {}
  }

  /* -------------------- Command Palette (Cmd+K / Ctrl+K) -------------------- */
  let cmdkSelectedIdx = 0;
  let cmdkCurrentItems = [];

  function navigateTo(href) {
    if (window.htmx && document.getElementById("app-main")) {
      window.htmx.ajax("GET", href, {
        target: "#app-main",
        swap: "innerHTML show:window:top",
      });
      if (window.history && window.history.pushState) {
        window.history.pushState({}, "", href);
      }
    } else {
      window.location.href = href;
    }
  }

  function buildCmdkBaseItems() {
    const items = [
      { group: "Navigate", label: "Overview", keywords: "home treasury balances", run: function () { navigateTo("/"); } },
      { group: "Navigate", label: "Federations", keywords: "mints ecash join", run: function () { navigateTo("/ui/federations"); } },
      { group: "Lightning", label: "Lightning Channels", keywords: "liquidity open close fees", run: function () { navigateTo("/ui/lightning/channels"); } },
      { group: "Lightning", label: "Lightning Payments", keywords: "send receive bolt11 bolt12 invoice offer", run: function () { navigateTo("/ui/lightning/payments"); } },
      { group: "Lightning", label: "On-Chain Wallet", keywords: "bitcoin deposit withdraw utxo", run: function () { navigateTo("/ui/lightning/wallet"); } },
      { group: "Lightning", label: "Lightning Transactions", keywords: "history timeline", run: function () { navigateTo("/ui/lightning/transactions"); } },
      { group: "Lightning", label: "Node & Peers", keywords: "lnd ldk pubkey peer connect", run: function () { navigateTo("/ui/lightning/node"); } },
      { group: "Operations", label: "Activity & Logs", keywords: "events summary metrics", run: function () { navigateTo("/ui/activity"); } },
      { group: "Operations", label: "Settings & Security", keywords: "mnemonic phrase bitcoin shutdown", run: function () { navigateTo("/ui/settings"); } },
      { group: "Action", label: "Export Invite Codes Backup (.json)", keywords: "download backup", run: function () { window.location.href = "/ui/export-invite-codes"; } },
      { group: "Action", label: "Open Diagnostics & Error Log", keywords: "errors debug", run: function () { openDiagnosticsDrawer(); } },
      { group: "Preferences", label: "Toggle Light / Dark Theme", keywords: "appearance dark mode", run: function () { toggleTheme(); } },
      { group: "Preferences", label: "Display Units: BTC", keywords: "currency format", run: function () { setUnit("btc"); } },
      { group: "Preferences", label: "Display Units: sats", keywords: "currency format", run: function () { setUnit("sats"); } },
      { group: "Preferences", label: "Display Units: msats", keywords: "currency format", run: function () { setUnit("msats"); } },
    ];

    // Dynamically include every connected federation from the sidebar
    document.querySelectorAll("#sidebar-nav a.nav-subitem").forEach(function (link) {
      const href = link.getAttribute("href");
      const nameEl = link.querySelector(".nav-label");
      const name = nameEl ? nameEl.textContent.trim() : "";
      if (href && name) {
        items.push({
          group: "Federation",
          label: name,
          keywords: "federation ecash fees deposit withdraw " + name.toLowerCase(),
          run: function () { navigateTo(href); },
        });
      }
    });

    return items;
  }

  function renderCmdkList(query) {
    const list = document.getElementById("cmdk-results");
    if (!list) return;
    const raw = (query || "").trim();
    const lower = raw.toLowerCase();
    const base = buildCmdkBaseItems();

    const items = [];
    // Smart paste detection for BOLT11 / BOLT12 / Federation invite codes
    if (lower.startsWith("lnbc") || lower.startsWith("lntb") || lower.startsWith("lnbcrt") || lower.startsWith("lno")) {
      const kind = lower.startsWith("lno") ? "BOLT12 Offer" : "BOLT11 Invoice";
      items.push({
        group: "Smart Action",
        label: "Pay detected " + kind + " →",
        smart: true,
        run: function () {
          try { sessionStorage.setItem("fm-gw-pending-pay", raw); } catch (_) {}
          navigateTo("/ui/lightning/payments");
        },
      });
    } else if (lower.startsWith("fed1")) {
      items.push({
        group: "Smart Action",
        label: "Connect Federation with pasted Invite Code →",
        smart: true,
        run: function () {
          try { sessionStorage.setItem("fm-gw-pending-invite", raw); } catch (_) {}
          navigateTo("/ui/federations");
        },
      });
    }

    base.forEach(function (item) {
      if (!lower || item.label.toLowerCase().includes(lower) || item.group.toLowerCase().includes(lower) || (item.keywords && item.keywords.includes(lower))) {
        items.push(item);
      }
    });

    cmdkCurrentItems = items;
    if (cmdkSelectedIdx >= items.length) cmdkSelectedIdx = 0;

    list.textContent = "";
    if (items.length === 0) {
      const empty = document.createElement("div");
      empty.className = "muted";
      empty.style.padding = "1.2rem";
      empty.style.textAlign = "center";
      empty.textContent = "No matching workspaces, federations, or commands.";
      list.appendChild(empty);
      return;
    }

    items.forEach(function (item, idx) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "cmdk-item" + (item.smart ? " cmdk-item--smart" : "") + (idx === cmdkSelectedIdx ? " is-selected" : "");
      const labelSpan = document.createElement("span");
      labelSpan.textContent = item.label;
      const groupSpan = document.createElement("span");
      groupSpan.className = "cmdk-item-group";
      groupSpan.textContent = item.group;
      btn.appendChild(labelSpan);
      btn.appendChild(groupSpan);
      btn.addEventListener("click", function () {
        closeCmdk();
        item.run();
      });
      list.appendChild(btn);
    });
  }

  function openCmdk() {
    const backdrop = document.getElementById("cmdk-modal");
    if (!backdrop) return;
    backdrop.hidden = false;
    cmdkSelectedIdx = 0;
    const input = document.getElementById("cmdk-input");
    if (input) {
      input.value = "";
      renderCmdkList("");
      input.focus();
    }
  }

  function closeCmdk() {
    const backdrop = document.getElementById("cmdk-modal");
    if (backdrop) backdrop.hidden = true;
  }

  function toggleTheme() {
    applyTheme(getTheme() === "dark" ? "light" : "dark");
  }

  /* -------------------- Global Unit Formatting -------------------- */
  function getUnit() {
    try {
      const saved = localStorage.getItem(UNIT_KEY);
      if (saved === "btc" || saved === "sats" || saved === "msats") return saved;
    } catch (_) {}
    return "sats";
  }

  function formatMsats(msatsBigInt, unit) {
    const neg = msatsBigInt < 0n;
    const abs = neg ? -msatsBigInt : msatsBigInt;
    const prefix = neg ? "-" : "";

    if (unit === "btc") {
      const whole = abs / 100000000000n;
      const frac = (abs % 100000000000n)
        .toString()
        .padStart(11, "0")
        .slice(0, 8);
      return prefix + whole.toString() + "." + frac + " BTC";
    }
    if (unit === "sats") {
      const wholeSats = abs / 1000n;
      const remMsats = abs % 1000n;
      const formatted = Number(wholeSats).toLocaleString();
      if (remMsats === 0n) {
        return prefix + formatted + " sats";
      }
      const frac = remMsats.toString().padStart(3, "0").replace(/0+$/, "");
      return prefix + formatted + "." + frac + " sats";
    }
    return prefix + Number(abs).toLocaleString() + " msats";
  }

  function applyUnits(root) {
    const unit = getUnit();
    document.querySelectorAll("[data-unit-choice]").forEach(function (btn) {
      const active = btn.getAttribute("data-unit-choice") === unit;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });

    const scope = root || document;
    scope.querySelectorAll("[data-msats]").forEach(function (el) {
      const raw = el.getAttribute("data-msats");
      if (raw === null || raw === "") return;
      try {
        const val = BigInt(raw);
        el.textContent = formatMsats(val, unit);
      } catch (_) {}
    });
  }

  function setUnit(unit) {
    if (unit !== "btc" && unit !== "sats" && unit !== "msats") return;
    try {
      localStorage.setItem(UNIT_KEY, unit);
    } catch (_) {}
    applyUnits(document);
  }

  /* -------------------- Reliable Clipboard (HTTP & HTTPS) -------------------- */
  function copyText(text, triggerEl) {
    function markCopied() {
      if (triggerEl) {
        triggerEl.classList.add("is-copied");
        const prev = triggerEl.getAttribute("data-copy-prev") || triggerEl.textContent;
        if (triggerEl.hasAttribute("data-copy-label")) {
          triggerEl.setAttribute("data-copy-prev", prev);
          triggerEl.textContent = "Copied!";
          setTimeout(function () {
            triggerEl.textContent = prev;
            triggerEl.classList.remove("is-copied");
          }, 1500);
        } else {
          setTimeout(function () {
            triggerEl.classList.remove("is-copied");
          }, 1500);
        }
      }
      showToast({ kind: "success", title: "Copied to clipboard", message: "" });
    }

    function fallbackCopy() {
      try {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.top = "-9999px";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        ta.setSelectionRange(0, text.length);
        const ok = document.execCommand("copy");
        document.body.removeChild(ta);
        if (ok) {
          markCopied();
        } else {
          showToast({
            kind: "warning",
            title: "Clipboard blocked",
            message: "Browser blocked automatic copy — please select and copy manually.",
          });
        }
      } catch (_) {
        showToast({
          kind: "warning",
          title: "Clipboard unavailable",
          message: "Please select and copy the text manually.",
        });
      }
    }

    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(markCopied, fallbackCopy);
    } else {
      fallbackCopy();
    }
  }

  /* -------------------- Toasts -------------------- */
  function showToast(opts) {
    const stack = document.getElementById("toast-stack");
    if (!stack) return;

    const kind = opts.kind || "info";
    const toast = document.createElement("div");
    toast.className = "toast toast--" + kind;
    toast.setAttribute("role", kind === "danger" ? "alert" : "status");

    const body = document.createElement("div");
    body.className = "toast-body";

    const titleEl = document.createElement("div");
    titleEl.className = "toast-title";
    titleEl.textContent = opts.title || "Notice";
    body.appendChild(titleEl);

    if (opts.message) {
      const msgEl = document.createElement("div");
      msgEl.className = "toast-msg";
      msgEl.textContent = opts.message;
      body.appendChild(msgEl);
    }

    if (opts.actionLabel && typeof opts.onAction === "function") {
      const actions = document.createElement("div");
      actions.className = "toast-actions";
      const actBtn = document.createElement("button");
      actBtn.type = "button";
      actBtn.className = "btn btn--sm";
      actBtn.textContent = opts.actionLabel;
      actBtn.addEventListener("click", function () {
        opts.onAction();
        toast.remove();
      });
      actions.appendChild(actBtn);
      body.appendChild(actions);
    }

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "btn btn--ghost btn--sm";
    closeBtn.setAttribute("aria-label", "Dismiss notification");
    closeBtn.textContent = "×";
    closeBtn.addEventListener("click", function () {
      toast.remove();
    });

    toast.appendChild(body);
    toast.appendChild(closeBtn);
    stack.appendChild(toast);

    if (kind !== "danger") {
      setTimeout(function () {
        toast.remove();
      }, 4500);
    }
  }

  /* -------------------- Diagnostics / Error History -------------------- */
  function formatDiagnosticReport(entry) {
    return [
      "Fedimint Gateway UI Diagnostic Report",
      "Time: " + entry.timestamp,
      "Endpoint: " + (entry.endpoint || "unknown"),
      "Status: " + (entry.status || "n/a"),
      "Title: " + entry.title,
      "Summary: " + entry.summary,
      entry.hint ? "Hint: " + entry.hint : null,
      "Details:\n" + (entry.details || "(none)"),
    ]
      .filter(Boolean)
      .join("\n");
  }

  function renderDiagnostics() {
    const countEl = document.getElementById("diag-count");
    if (countEl) {
      countEl.textContent = String(state.diagnostics.length);
      countEl.hidden = state.diagnostics.length === 0;
    }

    const listEl = document.getElementById("diag-list");
    if (!listEl) return;

    listEl.textContent = "";
    if (state.diagnostics.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const title = document.createElement("p");
      title.className = "empty-title";
      title.textContent = "No errors recorded";
      const desc = document.createElement("p");
      desc.className = "empty-desc";
      desc.textContent =
        "Any failed request, validation issue, or connection drop in this session will appear here with full technical details.";
      empty.appendChild(title);
      empty.appendChild(desc);
      listEl.appendChild(empty);
      return;
    }

    state.diagnostics.forEach(function (entry) {
      const card = document.createElement("div");
      card.className = "diag-item";

      const meta = document.createElement("div");
      meta.className = "diag-meta";
      const ep = document.createElement("span");
      ep.textContent = (entry.status ? "[" + entry.status + "] " : "") + (entry.endpoint || "");
      const ts = document.createElement("span");
      ts.textContent = entry.timestamp;
      meta.appendChild(ep);
      meta.appendChild(ts);

      const title = document.createElement("div");
      title.className = "err-card-title";
      title.textContent = entry.title;

      const summary = document.createElement("div");
      summary.className = "err-card-summary";
      summary.textContent = entry.summary;

      card.appendChild(meta);
      card.appendChild(title);
      card.appendChild(summary);

      if (entry.hint) {
        const hint = document.createElement("div");
        hint.className = "err-card-hint";
        hint.textContent = entry.hint;
        card.appendChild(hint);
      }

      if (entry.details) {
        const details = document.createElement("details");
        details.className = "err-tech";
        const sum = document.createElement("summary");
        sum.textContent = "Technical details";
        const pre = document.createElement("pre");
        pre.textContent = entry.details;
        details.appendChild(sum);
        details.appendChild(pre);
        card.appendChild(details);
      }

      const actions = document.createElement("div");
      actions.className = "row-gap";
      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn btn--sm";
      copyBtn.textContent = "Copy Diagnostic";
      copyBtn.addEventListener("click", function () {
        copyText(formatDiagnosticReport(entry), copyBtn);
      });
      actions.appendChild(copyBtn);
      card.appendChild(actions);

      listEl.appendChild(card);
    });
  }

  function recordError(entry) {
    const normalized = {
      timestamp: new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC",
      title: entry.title || "Request failed",
      summary: entry.summary || "An unexpected error occurred.",
      hint: entry.hint || "",
      details: entry.details || "",
      status: entry.status || "",
      endpoint: entry.endpoint || "",
    };
    state.diagnostics.unshift(normalized);
    if (state.diagnostics.length > MAX_DIAGNOSTICS) {
      state.diagnostics.length = MAX_DIAGNOSTICS;
    }
    renderDiagnostics();

    if (!entry.silentToast) {
      showToast({
        kind: "danger",
        title: normalized.title,
        message: normalized.summary,
        actionLabel: "Inspect Details",
        onAction: openDiagnosticsDrawer,
      });
    }
  }

  function markErrorSeen(entry) {
    const key = JSON.stringify([entry.title, entry.endpoint, entry.details]);
    const last = state.errorsLastSeen.get(key);
    const now = Date.now();
    state.errorsLastSeen.set(key, now);
    return last !== undefined && now - last < REPEATED_ERROR_MS;
  }

  /* Logs the error cards within a page or fragment. */
  function recordErrorCards(root) {
    const cards = Array.from(root.querySelectorAll("[data-diagnostic]"));
    if (root.matches && root.matches("[data-diagnostic]")) cards.push(root);
    cards.forEach(function (card) {
      let entry;
      try {
        entry = JSON.parse(card.getAttribute("data-diagnostic"));
      } catch (_) {
        return;
      }
      if (!markErrorSeen(entry)) recordError(entry);
    });
  }

  /* Logs the loss of the Lightning connection once per outage. */
  function checkGatewayState() {
    const strip = document.getElementById("health-status");
    const current = strip && strip.getAttribute("data-gateway-state");
    if (!current || current === state.gatewayState) return;
    const previous = state.gatewayState;
    state.gatewayState = current;
    if (current !== "Disconnected") return;
    recordError({
      title: "Lightning node disconnected",
      summary: "The gateway is not connected to its Lightning node.",
      hint: "Check that the Lightning node is running and reachable. The gateway keeps trying to reconnect.",
      details: previous
        ? "Gateway state changed from " + previous + " to " + current
        : "Gateway state was " + current + " when the page was loaded",
      endpoint: "/ui/health",
      silentToast: !previous,
    });
  }

  function clearDiagnostics() {
    state.diagnostics = [];
    renderDiagnostics();
  }

  function openDiagnosticsDrawer() {
    const backdrop = document.getElementById("diag-drawer");
    if (!backdrop) return;
    renderDiagnostics();
    backdrop.hidden = false;
  }

  function closeDiagnosticsDrawer() {
    const backdrop = document.getElementById("diag-drawer");
    if (backdrop) backdrop.hidden = true;
  }

  /* -------------------- Connection Banner -------------------- */
  function setOfflineBanner(offline, detail) {
    const banner = document.getElementById("conn-banner");
    if (!banner) return;
    banner.hidden = !offline;
    const msg = document.getElementById("conn-banner-text");
    if (msg && detail) {
      msg.textContent = detail;
    }
  }

  /* -------------------- Action Drawer & Confirm Modal -------------------- */
  function openActionDrawer(title, opts) {
    const backdrop = document.getElementById("action-drawer");
    if (!backdrop) return;
    const titleEl = document.getElementById("action-drawer-title");
    if (titleEl && title) titleEl.textContent = title;
    state.drawerLocked = Boolean(opts && opts.locked);
    const closeBtn = document.getElementById("action-drawer-close");
    if (closeBtn) closeBtn.hidden = state.drawerLocked;
    backdrop.hidden = false;
  }

  function openDrawerFromTemplate(templateId, title) {
    const tpl = document.getElementById(templateId);
    const body = document.getElementById("action-drawer-body");
    if (!tpl || !body) return;
    body.textContent = "";
    const clone = tpl.content.cloneNode(true);
    body.appendChild(clone);
    if (window.htmx) {
      window.htmx.process(body);
    }
    applyUnits(body);
    initInteractiveHelpers(body);
    openActionDrawer(title || "Action", { locked: false });
    const firstInput = body.querySelector("input:not([type='hidden']), textarea, select");
    if (firstInput) firstInput.focus();
  }

  /* -------------------- Workspace Tabs -------------------- */
  function activateTab(tabGroup, tabName, updateUrl) {
    document
      .querySelectorAll('[data-tab-group="' + tabGroup + '"][data-tab-target]')
      .forEach(function (btn) {
        const active = btn.getAttribute("data-tab-target") === tabName;
        btn.classList.toggle("active", active);
        btn.setAttribute("aria-selected", active ? "true" : "false");
      });
    document
      .querySelectorAll('[data-tab-panel-group="' + tabGroup + '"][data-tab-panel]')
      .forEach(function (panel) {
        panel.hidden = panel.getAttribute("data-tab-panel") !== tabName;
      });
    if (updateUrl && window.history && window.history.replaceState) {
      try {
        const url = new URL(window.location.href);
        url.searchParams.set("tab", tabName);
        window.history.replaceState({}, "", url.toString());
      } catch (_) {}
    }
  }

  /* -------------------- XSS-Safe Batch Federation Recovery -------------------- */
  function setBatchError(root, msg) {
    const box = root.querySelector("#batch-recovery-error");
    if (!box) return;
    if (!msg) {
      box.hidden = true;
      box.textContent = "";
      return;
    }
    box.hidden = false;
    box.textContent = "";
    const title = document.createElement("div");
    title.className = "err-card-title";
    title.textContent = "Cannot start recovery";
    const summary = document.createElement("div");
    summary.className = "err-card-summary";
    summary.textContent = msg;
    box.appendChild(title);
    box.appendChild(summary);
  }

  async function startBatchRecovery(btn) {
    const root = btn.closest("#batch-recovery-root") || document;
    const fileInput = root.querySelector("#invite-codes-file");
    setBatchError(root, "");

    if (!fileInput || !fileInput.files || fileInput.files.length === 0) {
      setBatchError(root, "Please choose a gateway-invite-codes.json file first.");
      return;
    }

    const file = fileInput.files[0];
    if (!file.name.toLowerCase().endsWith(".json") && file.type !== "application/json") {
      setBatchError(root, "Selected file must be a JSON file (.json).");
      return;
    }
    if (file.size > 1024 * 1024) {
      setBatchError(root, "File is too large. Maximum allowed size is 1 MB.");
      return;
    }

    let recoveryData = null;
    try {
      const text = await file.text();
      recoveryData = JSON.parse(text);
    } catch (err) {
      setBatchError(root, "Failed to parse JSON file: " + (err && err.message ? err.message : String(err)));
      return;
    }

    if (!recoveryData || typeof recoveryData !== "object" || Array.isArray(recoveryData)) {
      setBatchError(root, "Invalid backup format: expected a JSON object mapping federation IDs to invite code lists.");
      return;
    }

    const fedIds = Object.keys(recoveryData);
    if (fedIds.length === 0) {
      setBatchError(root, "No federations were found in the uploaded backup file.");
      return;
    }

    const selectStep = root.querySelector("#batch-step-select");
    const progressStep = root.querySelector("#batch-step-progress");
    const resultsStep = root.querySelector("#batch-step-results");
    const listEl = root.querySelector("#batch-status-list");
    const progressText = root.querySelector("#batch-progress-text");
    const progressPct = root.querySelector("#batch-progress-pct");
    const progressFill = root.querySelector("#batch-progress-fill");

    if (selectStep) selectStep.hidden = true;
    if (progressStep) progressStep.hidden = false;
    if (resultsStep) resultsStep.hidden = true;
    setDrawerLocked(true);

    const results = { recovered: [], failed: [] };

    function setProgress(done, total) {
      const pct = total > 0 ? Math.round((done / total) * 100) : 0;
      if (progressText) progressText.textContent = "Processing " + done + " of " + total + " federation(s)...";
      if (progressPct) progressPct.textContent = pct + "%";
      if (progressFill) progressFill.style.width = pct + "%";
    }

    const rowMap = new Map();
    if (listEl) {
      listEl.textContent = "";
      fedIds.forEach(function (fedId) {
        const row = document.createElement("div");
        row.className = "list-row";
        const main = document.createElement("div");
        main.className = "list-row-main";
        const idSpan = document.createElement("div");
        idSpan.className = "mono";
        idSpan.style.fontSize = "0.78rem";
        idSpan.textContent = fedId.length > 20 ? fedId.slice(0, 10) + "..." + fedId.slice(-8) : fedId;
        const msgSpan = document.createElement("div");
        msgSpan.className = "list-row-meta";
        msgSpan.textContent = "Waiting...";
        main.appendChild(idSpan);
        main.appendChild(msgSpan);

        const badge = document.createElement("span");
        badge.className = "pill";
        badge.textContent = "Pending";

        row.appendChild(main);
        row.appendChild(badge);
        listEl.appendChild(row);
        rowMap.set(fedId, { badge: badge, msgSpan: msgSpan });
      });
    }

    function updateRow(fedId, pillClass, label, detail) {
      const entry = rowMap.get(fedId);
      if (!entry) return;
      entry.badge.className = "pill " + pillClass;
      entry.badge.textContent = label;
      if (detail) entry.msgSpan.textContent = detail;
    }

    setProgress(0, fedIds.length);

    for (let i = 0; i < fedIds.length; i++) {
      const fedId = fedIds[i];
      const codes = recoveryData[fedId];
      updateRow(fedId, "pill--info", "Recovering...", "Connecting to federation peers...");

      if (!Array.isArray(codes) || codes.length === 0 || typeof codes[0] !== "string") {
        const errMsg = "No valid invite codes available for this federation.";
        results.failed.push({ id: fedId, error: errMsg });
        updateRow(fedId, "pill--danger", "Failed", errMsg);
        setProgress(i + 1, fedIds.length);
        continue;
      }

      const params = new URLSearchParams();
      params.append("invite_code", codes[0]);
      params.append("recover", "true");

      try {
        const resp = await fetch("/ui/federations/join", {
          method: "POST",
          headers: {
            Accept: "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: params.toString(),
        });

        const contentType = resp.headers.get("content-type") || "";
        if (resp.status === 401) {
          setDrawerLocked(false);
          window.location.href = "/login?session_expired=1";
          return;
        }

        if (!contentType.includes("application/json")) {
          const rawText = (await resp.text()).trim();
          const errMsg = "Server returned non-JSON response (HTTP " + resp.status + ").";
          results.failed.push({ id: fedId, error: errMsg });
          updateRow(fedId, "pill--danger", "HTTP " + resp.status, rawText.slice(0, 140) || errMsg);
          recordError({
            title: "Batch recovery error (" + fedId.slice(0, 8) + ")",
            summary: errMsg,
            details: rawText || errMsg,
            status: String(resp.status),
            endpoint: "/ui/federations/join",
            silentToast: true,
          });
          setProgress(i + 1, fedIds.length);
          continue;
        }

        const data = await resp.json();
        if (data.status === "success") {
          const name =
            data.federation_info && data.federation_info.federation_name
              ? data.federation_info.federation_name
              : fedId.slice(0, 12);
          results.recovered.push({ id: fedId, name: name });
          updateRow(fedId, "pill--success", "Recovered", name);
        } else {
          const errMsg = data.error || "Unknown error";
          results.failed.push({ id: fedId, error: errMsg });
          updateRow(fedId, "pill--danger", "Failed", errMsg);
          recordError({
            title: "Failed to recover " + fedId.slice(0, 10),
            summary: errMsg,
            details: errMsg,
            status: String(resp.status),
            endpoint: "/ui/federations/join",
            silentToast: true,
          });
        }
      } catch (netErr) {
        const errMsg = "Network error: " + (netErr && netErr.message ? netErr.message : String(netErr));
        results.failed.push({ id: fedId, error: errMsg });
        updateRow(fedId, "pill--danger", "Network Error", errMsg);
        recordError({
          title: "Network error during recovery",
          summary: errMsg,
          details: errMsg,
          status: "NETWORK",
          endpoint: "/ui/federations/join",
          silentToast: true,
        });
      }
      setProgress(i + 1, fedIds.length);
    }

    setDrawerLocked(false);

    if (resultsStep) {
      resultsStep.hidden = false;
      const summaryEl = root.querySelector("#batch-results-summary");
      const detailsEl = root.querySelector("#batch-results-details");
      if (summaryEl) {
        if (results.failed.length === 0) {
          summaryEl.className = "banner banner--success";
          summaryEl.textContent = "All " + results.recovered.length + " federation(s) recovered successfully.";
        } else if (results.recovered.length === 0) {
          summaryEl.className = "banner banner--danger";
          summaryEl.textContent = "Recovery failed for all " + results.failed.length + " federation(s). See details below or in Diagnostics.";
        } else {
          summaryEl.className = "banner banner--warning";
          summaryEl.textContent =
            "Partial success: " + results.recovered.length + " recovered, " + results.failed.length + " failed.";
        }
      }
      if (detailsEl) {
        detailsEl.textContent = "";
        if (results.failed.length > 0) {
          const list = document.createElement("div");
          list.className = "stack";
          results.failed.forEach(function (item) {
            const box = document.createElement("div");
            box.className = "err-card";
            const t = document.createElement("div");
            t.className = "err-card-title mono";
            t.textContent = item.id;
            const s = document.createElement("div");
            s.className = "err-card-summary";
            s.textContent = item.error;
            box.appendChild(t);
            box.appendChild(s);
            list.appendChild(box);
          });
          detailsEl.appendChild(list);
        }
      }
    }
  }

  function setDrawerLocked(locked) {
    state.drawerLocked = Boolean(locked);
    const closeBtn = document.getElementById("action-drawer-close");
    if (closeBtn) closeBtn.hidden = state.drawerLocked;
  }

  function closeActionDrawer(force) {
    if (state.drawerLocked && !force) return;
    const backdrop = document.getElementById("action-drawer");
    if (backdrop) backdrop.hidden = true;
    const body = document.getElementById("action-drawer-body");
    if (body) body.textContent = "";
    state.drawerLocked = false;
  }

  function openConfirmModal(opts) {
    const modal = document.getElementById("confirm-modal");
    if (!modal) {
      if (typeof opts.onConfirm === "function") opts.onConfirm();
      return;
    }
    const titleEl = document.getElementById("confirm-modal-title");
    const bodyEl = document.getElementById("confirm-modal-body");
    const okBtn = document.getElementById("confirm-modal-ok");

    if (titleEl) titleEl.textContent = opts.title || "Confirm Action";
    if (bodyEl) bodyEl.textContent = opts.message || "Are you sure you want to continue?";
    if (okBtn) {
      okBtn.textContent = opts.confirmLabel || "Confirm";
      okBtn.className = opts.danger ? "btn btn--danger" : "btn btn--primary";
    }
    state.pendingConfirm = typeof opts.onConfirm === "function" ? opts.onConfirm : null;
    modal.hidden = false;
  }

  function closeConfirmModal() {
    const modal = document.getElementById("confirm-modal");
    if (modal) modal.hidden = true;
    state.pendingConfirm = null;
  }

  /* -------------------- Mobile Sidebar -------------------- */
  function toggleSidebar(force) {
    const sidebar = document.getElementById("app-sidebar");
    const backdrop = document.getElementById("sidebar-backdrop");
    if (!sidebar) return;
    const next = typeof force === "boolean" ? force : !sidebar.classList.contains("is-open");
    sidebar.classList.toggle("is-open", next);
    if (backdrop) backdrop.classList.toggle("is-open", next);
  }

  /* -------------------- BIP39 Recovery Helper -------------------- */
  function initBip39Validation(root) {
    const scope = root || document;
    const form = scope.querySelector("#recover-wallet-form");
    if (!form || !Array.isArray(window.FM_BIP39_WORDS)) return;

    const wordSet = new Set(window.FM_BIP39_WORDS.map(function (w) { return w.toLowerCase(); }));
    const inputs = Array.from(form.querySelectorAll('input[id^="word"]'));

    function validateInput(input) {
      const value = input.value.trim().toLowerCase();
      input.classList.remove("input--valid", "input--invalid");
      if (value.length > 0) {
        input.classList.add(wordSet.has(value) ? "input--valid" : "input--invalid");
      }
    }

    inputs.forEach(function (input, idx) {
      validateInput(input);
      input.addEventListener("input", function () {
        validateInput(input);
      });
      input.addEventListener("paste", function (evt) {
        const pasted = (evt.clipboardData || window.clipboardData).getData("text");
        if (!pasted) return;
        const words = pasted.trim().split(/\s+/).filter(Boolean);
        if (words.length >= 2) {
          evt.preventDefault();
          for (let i = 0; i < words.length && idx + i < inputs.length; i++) {
            inputs[idx + i].value = words[i].toLowerCase();
            validateInput(inputs[idx + i]);
          }
          const nextIdx = Math.min(idx + words.length, inputs.length - 1);
          inputs[nextIdx].focus();
        }
      });
    });
  }

  /* -------------------- Global HTMX Error & Lifecycle Interceptors -------------------- */
  function describeHttpError(status, endpoint, bodyText) {
    if (status === 403) {
      return {
        title: "Request blocked (403 Forbidden)",
        summary: "The gateway rejected this request due to origin/CSRF protection.",
        hint: "Reload the page from the same host URL (avoid mixing localhost and 127.0.0.1 or stale tabs).",
      };
    }
    if (status === 404) {
      return {
        title: "Endpoint unavailable (404)",
        summary: "The requested route is not available in the gateway's current state.",
        hint: "If the gateway is not yet configured, finish wallet setup first.",
      };
    }
    if (status === 422 || status === 400) {
      return {
        title: "Invalid input (" + status + ")",
        summary: (bodyText || "One or more form fields could not be processed.").slice(0, 220),
        hint: "Double-check addresses, amounts, and identifiers, then try again.",
      };
    }
    if (status >= 500) {
      return {
        title: "Gateway error (" + status + ")",
        summary: (bodyText || "The gateway encountered an internal error.").slice(0, 220),
        hint: "Inspect technical details below or check gatewayd logs if the issue persists.",
      };
    }
    return {
      title: "Request failed (" + status + ")",
      summary: (bodyText || "The server returned an unexpected response.").slice(0, 220),
      hint: "",
    };
  }

  function wireHtmxListeners() {
    document.body.addEventListener("htmx:responseError", function (evt) {
      const detail = evt.detail || {};
      const xhr = detail.xhr;
      const status = xhr ? xhr.status : 0;
      const path = (detail.pathInfo && detail.pathInfo.requestPath) || "";
      const rawText = xhr ? (xhr.responseText || "").trim() : "";

      // 401 is handled by HX-Redirect from UserAuth; avoid spurious toast if redirecting
      if (status === 401 && xhr && xhr.getResponseHeader("HX-Redirect")) {
        return;
      }

      const info = describeHttpError(status, path, rawText);
      recordError({
        title: info.title,
        summary: info.summary,
        hint: info.hint,
        details: rawText || ("HTTP " + status + " from " + path),
        status: String(status),
        endpoint: path,
      });
    });

    document.body.addEventListener("htmx:sendError", function (evt) {
      const detail = evt.detail || {};
      const path = (detail.pathInfo && detail.pathInfo.requestPath) || "";
      setOfflineBanner(
        true,
        "Cannot reach gatewayd — the daemon may be restarting or offline. Retrying automatically..."
      );
      recordError({
        title: "Connection lost",
        summary: "Could not reach the gateway server (" + path + ").",
        hint: "Check that gatewayd is running and reachable on your network.",
        details: "Network send error while requesting " + path,
        status: "NETWORK",
        endpoint: path,
        silentToast: path === "/ui/health",
      });
    });

    document.body.addEventListener("htmx:timeout", function (evt) {
      const detail = evt.detail || {};
      const path = (detail.pathInfo && detail.pathInfo.requestPath) || "";
      recordError({
        title: "Request timed out",
        summary: "The gateway took too long to respond to " + path + ".",
        hint: "Slow Lightning or on-chain operations may still complete in the background — refresh before retrying.",
        details: "HTMX request timeout on " + path,
        status: "TIMEOUT",
        endpoint: path,
      });
    });

    document.body.addEventListener("htmx:swapError", function (evt) {
      const detail = evt.detail || {};
      const path = (detail.pathInfo && detail.pathInfo.requestPath) || "";
      recordError({
        title: "UI update failed",
        summary: "Received a response from the gateway, but could not render it into the page.",
        hint: "Refresh the page to restore the view.",
        details: String(detail.error || "htmx:swapError"),
        status: "SWAP",
        endpoint: path,
      });
    });

    document.body.addEventListener("htmx:afterRequest", function (evt) {
      const detail = evt.detail || {};
      if (detail.successful) {
        setOfflineBanner(false);
      }
    });

    document.body.addEventListener("htmx:afterSwap", function (evt) {
      applyUnits(evt.target);
      initBip39Validation(evt.target);
      syncMnemonicTheme(getTheme());
      syncSendSubmitState(evt.target);
      initInteractiveHelpers(evt.target);
      recordErrorCards(evt.target);
      checkGatewayState();
      // Close mobile sidebar after navigating to a new workspace
      if (evt.target && evt.target.id === "app-main") {
        toggleSidebar(false);
      }
    });

    // Server-driven HX-Trigger notifications
    document.body.addEventListener("gw:toast", function (evt) {
      if (evt.detail) showToast(evt.detail);
    });

    document.body.addEventListener("gw:error", function (evt) {
      if (!evt.detail) return;
      // The response usually renders this error as a card too
      markErrorSeen(evt.detail);
      recordError(evt.detail);
    });

    document.body.addEventListener("gw:close-drawer", function () {
      closeActionDrawer(true);
    });
  }

  /* -------------------- Delegated Click & Keyboard Handling -------------------- */
  function wireDelegatedEvents() {
    document.addEventListener("click", function (evt) {
      const themeBtn = evt.target.closest("[data-theme-toggle]");
      if (themeBtn) {
        evt.preventDefault();
        toggleTheme();
        return;
      }

      const themeChoice = evt.target.closest("[data-theme-choice]");
      if (themeChoice) {
        evt.preventDefault();
        const chosen = themeChoice.getAttribute("data-theme-choice");
        if (chosen === "dark" || chosen === "light") {
          applyTheme(chosen);
        }
        return;
      }

      if (evt.target.closest("[data-cmdk-open]")) {
        evt.preventDefault();
        openCmdk();
        return;
      }
      if (evt.target.closest("[data-cmdk-close]") || evt.target.id === "cmdk-modal") {
        closeCmdk();
        return;
      }

      const pasteBtn = evt.target.closest("[data-paste-target]");
      if (pasteBtn) {
        evt.preventDefault();
        const target = document.getElementById(pasteBtn.getAttribute("data-paste-target"));
        if (target && navigator.clipboard && navigator.clipboard.readText) {
          navigator.clipboard.readText().then(
            function (text) {
              target.value = text.trim();
              target.focus();
              target.dispatchEvent(new Event("input", { bubbles: true }));
            },
            function () {
              showToast({
                kind: "warning",
                title: "Clipboard read blocked",
                message: "Press Ctrl+V / Cmd+V directly in the input field.",
              });
              target.focus();
            }
          );
        } else if (target) {
          showToast({
            kind: "info",
            title: "Paste manually",
            message: "Press Ctrl+V / Cmd+V in the highlighted field.",
          });
          target.focus();
        }
        return;
      }

      const unitBtn = evt.target.closest("[data-unit-choice]");
      if (unitBtn) {
        evt.preventDefault();
        setUnit(unitBtn.getAttribute("data-unit-choice"));
        return;
      }

      const copyBtn = evt.target.closest("[data-copy]");
      if (copyBtn) {
        evt.preventDefault();
        copyText(copyBtn.getAttribute("data-copy") || "", copyBtn);
        return;
      }

      const copyFromBtn = evt.target.closest("[data-copy-from]");
      if (copyFromBtn) {
        evt.preventDefault();
        const target = document.getElementById(copyFromBtn.getAttribute("data-copy-from"));
        if (target) {
          const text = "value" in target ? target.value : target.textContent;
          copyText(text || "", copyFromBtn);
        }
        return;
      }

      if (evt.target.closest("[data-diag-open]")) {
        evt.preventDefault();
        openDiagnosticsDrawer();
        return;
      }
      if (evt.target.closest("[data-diag-close]") || evt.target.id === "diag-drawer") {
        closeDiagnosticsDrawer();
        return;
      }
      if (evt.target.closest("[data-diag-clear]")) {
        evt.preventDefault();
        clearDiagnostics();
        return;
      }

      if (evt.target.closest("[data-drawer-close]") || evt.target.id === "action-drawer") {
        closeActionDrawer(false);
        return;
      }

      if (evt.target.closest("[data-confirm-cancel]") || evt.target.id === "confirm-modal") {
        closeConfirmModal();
        return;
      }
      if (evt.target.closest("[data-confirm-ok]")) {
        const fn = state.pendingConfirm;
        closeConfirmModal();
        if (typeof fn === "function") fn();
        return;
      }

      if (evt.target.closest("[data-sidebar-toggle]")) {
        evt.preventDefault();
        toggleSidebar();
        return;
      }
      if (evt.target.id === "sidebar-backdrop") {
        toggleSidebar(false);
        return;
      }

      const secretBtn = evt.target.closest("[data-toggle-secret]");
      if (secretBtn) {
        evt.preventDefault();
        const el = document.getElementById(secretBtn.getAttribute("data-toggle-secret"));
        if (!el) return;
        const showing = secretBtn.dataset.showing === "true";
        el.textContent = showing ? "••••••••" : (el.dataset.secret || "");
        secretBtn.textContent = showing ? "Show" : "Hide";
        secretBtn.dataset.showing = showing ? "false" : "true";
        return;
      }

      const retryBtn = evt.target.closest("[data-retry-health]");
      if (retryBtn && window.htmx) {
        evt.preventDefault();
        window.htmx.trigger("#health-status", "gw:poll");
        return;
      }

      const drawerTplBtn = evt.target.closest("[data-open-drawer-template]");
      if (drawerTplBtn) {
        evt.preventDefault();
        openDrawerFromTemplate(
          drawerTplBtn.getAttribute("data-open-drawer-template"),
          drawerTplBtn.getAttribute("data-drawer-title")
        );
        return;
      }

      const tabBtn = evt.target.closest("[data-tab-group][data-tab-target]");
      if (tabBtn) {
        evt.preventDefault();
        const shouldSyncUrl = tabBtn.getAttribute("data-tab-sync-url") !== "false";
        activateTab(
          tabBtn.getAttribute("data-tab-group"),
          tabBtn.getAttribute("data-tab-target"),
          shouldSyncUrl
        );
        return;
      }

      const toggleGroupBtn = evt.target.closest("[data-toggle-group][data-toggle-state]");
      if (toggleGroupBtn) {
        evt.preventDefault();
        const group = toggleGroupBtn.getAttribute("data-toggle-group");
        const checked = toggleGroupBtn.getAttribute("data-toggle-state") === "true";
        document.querySelectorAll(".event-group-" + group).forEach(function (cb) {
          cb.checked = checked;
        });
        return;
      }

      const toggleHiddenBtn = evt.target.closest("[data-toggle-hidden]");
      if (toggleHiddenBtn) {
        evt.preventDefault();
        const target = document.getElementById(toggleHiddenBtn.getAttribute("data-toggle-hidden"));
        if (target) {
          target.hidden = !target.hidden;
        }
        return;
      }

      const hideMnemonicBtn = evt.target.closest("[data-hide-mnemonic]");
      if (hideMnemonicBtn) {
        evt.preventDefault();
        const theme = getTheme();
        const iframe = document.getElementById("mnemonic-iframe");
        if (iframe) {
          iframe.src = "/ui/mnemonic/iframe?theme=" + encodeURIComponent(theme);
        }
        const pwd = document.getElementById("mnemonic-password-input");
        if (pwd) pwd.value = "";
        return;
      }

      const fillBtn = evt.target.closest("[data-fill-target]");
      if (fillBtn) {
        evt.preventDefault();
        const target = document.getElementById(fillBtn.getAttribute("data-fill-target"));
        if (target && "value" in target) {
          target.value = fillBtn.getAttribute("data-fill-value") || "";
          target.dispatchEvent(new Event("input", { bubbles: true }));
          target.focus();
        }
        return;
      }

      const catFilterBtn = evt.target.closest("[data-log-category]");
      if (catFilterBtn) {
        evt.preventDefault();
        const cat = catFilterBtn.getAttribute("data-log-category");
        const form = document.getElementById("payment-log-form");
        if (form) {
          form.querySelectorAll('input[name="event_kinds"]').forEach(function (cb) {
            if (cat === "all") {
              cb.checked = true;
            } else {
              cb.checked = cb.classList.contains("event-group-" + cat);
            }
          });
          document.querySelectorAll("[data-log-category]").forEach(function (b) {
            b.classList.toggle("active", b === catFilterBtn);
          });
          if (window.htmx) {
            window.htmx.trigger("#payment-log-refresh-btn", "click");
          }
        }
        return;
      }

      const clearBtn = evt.target.closest("[data-clear-target]");
      if (clearBtn) {
        evt.preventDefault();
        const target = document.getElementById(clearBtn.getAttribute("data-clear-target"));
        if (target) target.textContent = "";
        return;
      }

      const batchBtn = evt.target.closest("[data-start-batch-recovery]");
      if (batchBtn) {
        evt.preventDefault();
        startBatchRecovery(batchBtn);
        return;
      }

      const reloadBtn = evt.target.closest("[data-finish-batch-recovery]");
      if (reloadBtn) {
        evt.preventDefault();
        closeActionDrawer(true);
        window.location.href = "/ui/federations";
      }
    });

    // Live msats -> sats hints, live fee estimator, and Cmd+K search filtering
    document.addEventListener("input", function (evt) {
      const target = evt.target;
      if (!(target instanceof HTMLElement)) return;
      if (target.id === "cmdk-input" && target instanceof HTMLInputElement) {
        cmdkSelectedIdx = 0;
        renderCmdkList(target.value);
        return;
      }
      if (target instanceof HTMLInputElement && target.hasAttribute("data-msat-hint")) {
        updateMsatHint(target);
      }
      const feeForm = target.closest("[data-fee-calc]");
      if (feeForm) {
        updateFeePreview(feeForm);
      }
    });

    // Safe declarative checkbox -> disable input target (e.g. LND force-close fee rate)
    document.addEventListener("change", function (evt) {
      const target = evt.target;
      if (!(target instanceof HTMLInputElement)) return;
      const disableId = target.getAttribute("data-disable-target");
      if (!disableId) return;
      const input = document.getElementById(disableId);
      if (input) {
        input.disabled = target.checked;
      }
    });

    // Declarative in-app confirmation modal for destructive forms
    document.addEventListener("submit", function (evt) {
      const form = evt.target;
      if (!(form instanceof HTMLFormElement)) return;
      if (!form.hasAttribute("data-confirm-title") || form.dataset.confirmed === "true") {
        return;
      }
      evt.preventDefault();
      evt.stopPropagation();
      openConfirmModal({
        title: form.getAttribute("data-confirm-title"),
        message: form.getAttribute("data-confirm-body"),
        confirmLabel: form.getAttribute("data-confirm-label") || "Confirm",
        danger: form.getAttribute("data-confirm-danger") !== "false",
        onConfirm: function () {
          form.dataset.confirmed = "true";
          if (typeof form.requestSubmit === "function") {
            form.requestSubmit();
          } else {
            form.submit();
          }
          setTimeout(function () {
            delete form.dataset.confirmed;
          }, 0);
        },
      });
    }, true);

    document.addEventListener("keydown", function (evt) {
      if ((evt.metaKey || evt.ctrlKey) && evt.key.toLowerCase() === "k") {
        evt.preventDefault();
        const modal = document.getElementById("cmdk-modal");
        if (modal && !modal.hidden) {
          closeCmdk();
        } else {
          openCmdk();
        }
        return;
      }

      const cmdkModal = document.getElementById("cmdk-modal");
      if (cmdkModal && !cmdkModal.hidden) {
        if (evt.key === "ArrowDown") {
          evt.preventDefault();
          if (cmdkCurrentItems.length > 0) {
            cmdkSelectedIdx = (cmdkSelectedIdx + 1) % cmdkCurrentItems.length;
            const input = document.getElementById("cmdk-input");
            renderCmdkList(input ? input.value : "");
          }
          return;
        }
        if (evt.key === "ArrowUp") {
          evt.preventDefault();
          if (cmdkCurrentItems.length > 0) {
            cmdkSelectedIdx = (cmdkSelectedIdx - 1 + cmdkCurrentItems.length) % cmdkCurrentItems.length;
            const input = document.getElementById("cmdk-input");
            renderCmdkList(input ? input.value : "");
          }
          return;
        }
        if (evt.key === "Enter") {
          evt.preventDefault();
          const chosen = cmdkCurrentItems[cmdkSelectedIdx];
          if (chosen) {
            closeCmdk();
            chosen.run();
          }
          return;
        }
      }

      if (evt.key === "Escape") {
        closeCmdk();
        closeConfirmModal();
        closeDiagnosticsDrawer();
        closeActionDrawer(false);
        toggleSidebar(false);
      }
    });
  }

  /* -------------------- Bootstrap on DOMContentLoaded -------------------- */
  function init() {
    applyTheme(getTheme());
    applyUnits(document);
    initBip39Validation(document);
    initInteractiveHelpers(document);
    renderDiagnostics();
    recordErrorCards(document);
    checkGatewayState();
    wireDelegatedEvents();
    wireHtmxListeners();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }

  window.GatewayUI = {
    toggleTheme: toggleTheme,
    getTheme: getTheme,
    setUnit: setUnit,
    getUnit: getUnit,
    applyUnits: applyUnits,
    copyText: copyText,
    showToast: showToast,
    recordError: recordError,
    clearDiagnostics: clearDiagnostics,
    openDiagnosticsDrawer: openDiagnosticsDrawer,
    openActionDrawer: openActionDrawer,
    openDrawerFromTemplate: openDrawerFromTemplate,
    closeActionDrawer: closeActionDrawer,
    setDrawerLocked: setDrawerLocked,
    activateTab: activateTab,
    openConfirmModal: openConfirmModal,
  };
})();
