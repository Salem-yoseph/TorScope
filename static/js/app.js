"use strict";

(() => {
  const defaultDomainsEl = document.getElementById("default-domains-data");
  const DEFAULT_DOMAINS = defaultDomainsEl
    ? JSON.parse(defaultDomainsEl.textContent || "[]")
    : [];

  const elements = {
    announcer: document.getElementById("status-announcer"),
    errorBanner: document.getElementById("error-banner"),
    globalBadge: document.getElementById("global-scan-badge"),

    runAllBtn: document.getElementById("run-all-btn"),
    clearResultsBtn: document.getElementById("clear-results-btn"),
    runTorBtn: document.getElementById("run-tor-btn"),
    runDnsBtn: document.getElementById("run-dns-btn"),
    dnsSubmitBtn: document.getElementById("dns-submit-btn"),
    dnsResetBtn: document.getElementById("dns-reset-btn"),
    runNodesBtn: document.getElementById("run-nodes-btn"),

    dnsForm: document.getElementById("dns-form"),
    domainsInput: document.getElementById("custom-domains"),

    kpiTorValue: document.getElementById("kpi-tor-value"),
    kpiTorNote: document.getElementById("kpi-tor-note"),
    kpiDnsValue: document.getElementById("kpi-dns-value"),
    kpiDnsNote: document.getElementById("kpi-dns-note"),
    kpiNodesValue: document.getElementById("kpi-nodes-value"),
    kpiNodesNote: document.getElementById("kpi-nodes-note"),

    torSummary: document.getElementById("tor-summary"),
    torCards: document.getElementById("tor-cards"),
    dnsSummary: document.getElementById("dns-summary"),
    dnsTbody: document.getElementById("dns-tbody"),
    nodesSummary: document.getElementById("nodes-summary"),
    nodesTbody: document.getElementById("nodes-tbody"),

    privacyBtn: document.getElementById("privacy-info-btn"),
    privacyDialog: document.getElementById("privacy-dialog"),
    closeDialogBtn: document.getElementById("close-dialog-btn"),
  };

  function announce(message) {
    if (elements.announcer) {
      elements.announcer.textContent = message;
    }
  }

  function showError(message) {
    elements.errorBanner.textContent = message;
    elements.errorBanner.hidden = false;
  }

  function clearError() {
    elements.errorBanner.textContent = "";
    elements.errorBanner.hidden = true;
  }

  function createBadge(text, variant) {
    const span = document.createElement("span");
    span.className = `badge badge-${variant}`;
    span.textContent = text;
    return span;
  }

  function setSummaryState(el, text, state = "") {
    el.textContent = text;
    el.className = state ? `panel-summary state-${state}` : "panel-summary";
  }

  function parseDomainsInput() {
    const raw = elements.domainsInput.value || "";
    return raw
      .split(/[\s,;]+/)
      .map((item) => item.trim())
      .filter(Boolean);
  }

  function setBusy(buttons, busy) {
    buttons.forEach((btn) => {
      if (btn) btn.disabled = busy;
    });
  }

  function renderTorResults(data) {
    const circuits = data.circuits || [];
    elements.torCards.replaceChildren();

    circuits.forEach((circuit) => {
      const card = document.createElement("article");
      card.className = "tor-card";

      const head = document.createElement("div");
      head.className = "tor-card-head";

      const titleWrap = document.createElement("div");
      const title = document.createElement("h3");
      title.className = "tor-card-title";
      title.textContent = `Port ${circuit.port}`;
      const sub = document.createElement("p");
      sub.className = "tor-card-subtitle";
      sub.textContent = circuit.label;
      titleWrap.append(title, sub);

      let badge;
      if (circuit.is_tor) {
        badge = createBadge("Tor Verified", "ok");
      } else if (circuit.status === "not_tor") {
        badge = createBadge("Non-Tor Proxy", "danger");
      } else if (circuit.port_open) {
        badge = createBadge("Circuit Error", "warn");
      } else {
        badge = createBadge("Inactive", "neutral");
      }

      head.append(titleWrap, badge);

      const dl = document.createElement("dl");
      dl.className = "tor-metrics";

      const rows = [
        ["Socket State", circuit.port_open ? "Listening" : "Closed"],
        [
          "Tor Exit Relay IP",
          circuit.is_tor && circuit.exit_node_ip
            ? circuit.exit_node_ip
            : "Redacted / Not Active",
        ],
        [
          "Circuit Latency",
          circuit.latency_ms !== null && circuit.latency_ms !== undefined
            ? `${circuit.latency_ms} ms`
            : "—",
        ],
      ];

      rows.forEach(([label, val]) => {
        const row = document.createElement("div");
        row.className = "metric-row";
        const dt = document.createElement("dt");
        dt.textContent = label;
        const dd = document.createElement("dd");
        dd.className = "mono";
        dd.textContent = val;
        row.append(dt, dd);
        dl.appendChild(row);
      });

      const msg = document.createElement("p");
      msg.className = "tor-card-msg";
      msg.textContent = circuit.message;

      card.append(head, dl, msg);
      elements.torCards.appendChild(card);
    });

    if (data.tor_active) {
      setSummaryState(elements.torSummary, data.summary, "ok");
      elements.kpiTorValue.textContent = "Verified Active";
      elements.kpiTorNote.textContent = `Port(s): ${data.active_ports.join(", ")}`;
    } else if ((data.open_ports || []).length > 0) {
      setSummaryState(elements.torSummary, data.summary, "warn");
      elements.kpiTorValue.textContent = "Proxy Unverified";
      elements.kpiTorNote.textContent = `Open port(s) without Tor exit`;
    } else {
      setSummaryState(elements.torSummary, data.summary, "");
      elements.kpiTorValue.textContent = "Not Running";
      elements.kpiTorNote.textContent = "Ports 9050 & 9150 closed";
    }
  }

  function renderResolverCell(res) {
    const td = document.createElement("td");
    const ipWrap = document.createElement("div");
    ipWrap.className = "ip-list";

    if (res.ips && res.ips.length > 0) {
      res.ips.forEach((ip) => {
        const span = document.createElement("span");
        span.className = "mono";
        span.textContent = ip;
        ipWrap.appendChild(span);
      });
    } else {
      const errSpan = document.createElement("span");
      errSpan.textContent = res.error || "No records";
      ipWrap.appendChild(errSpan);
    }

    td.appendChild(ipWrap);

    if (res.latency_ms !== null && res.latency_ms !== undefined) {
      const meta = document.createElement("span");
      meta.className = "sub-meta mono";
      meta.textContent = `${res.latency_ms} ms`;
      td.appendChild(meta);
    }

    return td;
  }

  function verdictDisplay(verdict) {
    const map = {
      consistent: ["Consistent", "ok"],
      consistent_cdn: ["Consistent (CDN)", "ok"],
      mismatch: ["Divergent IPs", "warn"],
      doh_unreachable: ["DoH Unreachable", "warn"],
      blocked_or_nxdomain: ["Likely Blocked", "danger"],
      tampered_sinkhole: ["Sinkhole Tampering", "danger"],
      unresolved: ["Unresolved", "neutral"],
    };
    return map[verdict] || [verdict, "neutral"];
  }

  function renderDnsResults(data) {
    const rows = data.results || [];
    const summary = data.summary || {};
    elements.dnsTbody.replaceChildren();

    if (rows.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "empty-cell";
      td.textContent = "No DNS records returned.";
      tr.appendChild(td);
      elements.dnsTbody.appendChild(tr);
      return;
    }

    rows.forEach((row) => {
      const tr = document.createElement("tr");

      const domainTd = document.createElement("td");
      domainTd.className = "mono";
      domainTd.textContent = row.domain;

      const localTd = renderResolverCell(row.local);
      const dohTd = renderResolverCell(row.doh);

      const verdictTd = document.createElement("td");
      const [label, variant] = verdictDisplay(row.verdict);
      verdictTd.appendChild(createBadge(label, variant));

      const detailTd = document.createElement("td");
      detailTd.textContent = row.detail;

      tr.append(domainTd, localTd, dohTd, verdictTd, detailTd);
      elements.dnsTbody.appendChild(tr);
    });

    const tampered = summary.tampered_or_blocked || 0;
    const warnings = summary.warnings || 0;
    const total = summary.total || rows.length;
    const ok = summary.consistent || 0;

    if (tampered > 0) {
      setSummaryState(
        elements.dnsSummary,
        `Detected ${tampered} blocked or sinkholed domain(s) out of ${total} tested.`,
        "danger"
      );
      elements.kpiDnsValue.textContent = `${tampered} Blocked`;
      elements.kpiDnsNote.textContent = `${ok}/${total} consistent with DoH`;
    } else if (warnings > 0) {
      setSummaryState(
        elements.dnsSummary,
        `${ok}/${total} consistent; ${warnings} domain(s) showed IP divergence or DoH errors.`,
        "warn"
      );
      elements.kpiDnsValue.textContent = `${warnings} Divergence`;
      elements.kpiDnsNote.textContent = `${ok}/${total} matched DoH`;
    } else {
      setSummaryState(
        elements.dnsSummary,
        `All ${total} tested domain(s) match encrypted ${data.doh_provider} resolution.`,
        "ok"
      );
      elements.kpiDnsValue.textContent = "Clean";
      elements.kpiDnsNote.textContent = `${ok}/${total} matched DoH`;
    }
  }

  function renderPortCell(portInfo) {
    const td = document.createElement("td");
    td.className = "mono";
    if (portInfo.reachable) {
      td.appendChild(
        createBadge(`:${portInfo.port} (${portInfo.latency_ms} ms)`, "ok")
      );
    } else {
      td.appendChild(
        createBadge(`:${portInfo.port} (${portInfo.error || "blocked"})`, "danger")
      );
    }
    return td;
  }

  function renderNodeResults(data) {
    const authorities = data.authorities || [];
    const summary = data.summary || {};
    elements.nodesTbody.replaceChildren();

    authorities.forEach((auth) => {
      const tr = document.createElement("tr");

      const nameTd = document.createElement("td");
      const strong = document.createElement("strong");
      strong.textContent = auth.name;
      const role = document.createElement("span");
      role.className = "sub-meta";
      role.textContent = auth.role;
      nameTd.append(strong, role);

      const ipTd = document.createElement("td");
      ipTd.className = "mono";
      ipTd.textContent = auth.ip;

      const regionTd = document.createElement("td");
      regionTd.textContent = auth.region;

      const orTd = renderPortCell(auth.or_port);
      const dirTd = renderPortCell(auth.dir_port);

      const statusTd = document.createElement("td");
      if (auth.status === "reachable") {
        statusTd.appendChild(createBadge("Reachable", "ok"));
      } else if (auth.status === "partial") {
        statusTd.appendChild(createBadge("Partial", "warn"));
      } else {
        statusTd.appendChild(createBadge("Blocked", "danger"));
      }

      tr.append(nameTd, ipTd, regionTd, orTd, dirTd, statusTd);
      elements.nodesTbody.appendChild(tr);
    });

    const pct = summary.reachability_pct ?? 0;
    const avg = summary.avg_or_latency_ms;
    const accessible = (summary.reachable || 0) + (summary.partial || 0);
    const total = summary.total || authorities.length;

    if (accessible === 0 && total > 0) {
      setSummaryState(elements.nodesSummary, summary.assessment, "danger");
      elements.kpiNodesValue.textContent = "0% Reachable";
      elements.kpiNodesNote.textContent = "Direct Tor ports blocked";
    } else if ((summary.blocked || 0) > 0) {
      setSummaryState(elements.nodesSummary, summary.assessment, "warn");
      elements.kpiNodesValue.textContent = `${pct}% Reachable`;
      elements.kpiNodesNote.textContent = avg
        ? `Avg ORPort ${avg} ms`
        : `${accessible}/${total} accessible`;
    } else {
      setSummaryState(elements.nodesSummary, summary.assessment, "ok");
      elements.kpiNodesValue.textContent = `${pct}% Reachable`;
      elements.kpiNodesNote.textContent = avg
        ? `Avg ORPort ${avg} ms`
        : `${accessible}/${total} accessible`;
    }
  }

  async function fetchJson(url, options = {}) {
    const response = await fetch(url, {
      cache: "no-store",
      ...options,
      headers: {
        "Content-Type": "application/json",
        ...(options.headers || {}),
      },
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(body.error || `Request failed (${response.status})`);
    }
    return body;
  }

  async function runTorCheck() {
    clearError();
    setBusy([elements.runTorBtn], true);
    elements.globalBadge.textContent = "Checking Tor...";
    elements.globalBadge.className = "pill pill-warn";
    try {
      const data = await fetchJson("/api/tor-check");
      renderTorResults(data);
      announce("Tor circuit verification complete.");
      elements.globalBadge.textContent = "Updated";
      elements.globalBadge.className = "pill pill-ok";
    } catch (err) {
      showError(err.message);
      elements.globalBadge.textContent = "Error";
      elements.globalBadge.className = "pill pill-danger";
    } finally {
      setBusy([elements.runTorBtn], false);
    }
  }

  async function runDnsCheck() {
    clearError();
    const domains = parseDomainsInput();
    if (domains.length === 0) {
      showError("Please enter at least one valid domain name.");
      return;
    }
    setBusy([elements.runDnsBtn, elements.dnsSubmitBtn], true);
    elements.globalBadge.textContent = "Analyzing DNS...";
    elements.globalBadge.className = "pill pill-warn";
    try {
      const data = await fetchJson("/api/dns-check", {
        method: "POST",
        body: JSON.stringify({ domains }),
      });
      renderDnsResults(data);
      announce("DNS tampering analysis complete.");
      elements.globalBadge.textContent = "Updated";
      elements.globalBadge.className = "pill pill-ok";
    } catch (err) {
      showError(err.message);
      elements.globalBadge.textContent = "Error";
      elements.globalBadge.className = "pill pill-danger";
    } finally {
      setBusy([elements.runDnsBtn, elements.dnsSubmitBtn], false);
    }
  }

  async function runNodeProbe() {
    clearError();
    setBusy([elements.runNodesBtn], true);
    elements.globalBadge.textContent = "Probing Nodes...";
    elements.globalBadge.className = "pill pill-warn";
    try {
      const data = await fetchJson("/api/node-probe");
      renderNodeResults(data);
      announce("Tor Directory Authority probes complete.");
      elements.globalBadge.textContent = "Updated";
      elements.globalBadge.className = "pill pill-ok";
    } catch (err) {
      showError(err.message);
      elements.globalBadge.textContent = "Error";
      elements.globalBadge.className = "pill pill-danger";
    } finally {
      setBusy([elements.runNodesBtn], false);
    }
  }

  async function runFullDiagnostic() {
    clearError();
    const domains = parseDomainsInput();
    if (domains.length === 0) {
      showError("Please enter at least one valid domain name.");
      return;
    }
    const allBtns = [
      elements.runAllBtn,
      elements.runTorBtn,
      elements.runDnsBtn,
      elements.dnsSubmitBtn,
      elements.runNodesBtn,
    ];
    setBusy(allBtns, true);
    elements.globalBadge.textContent = "Running Full Scan...";
    elements.globalBadge.className = "pill pill-warn";
    announce("Running full censorship, DNS, and Tor circuit diagnostics.");

    try {
      const data = await fetchJson("/api/scan-all", {
        method: "POST",
        body: JSON.stringify({ domains }),
      });
      renderTorResults(data.tor);
      renderDnsResults(data.dns);
      renderNodeResults(data.nodes);
      elements.globalBadge.textContent = "Scan Complete";
      elements.globalBadge.className = "pill pill-ok";
      announce("Full TorScope diagnostic scan complete.");
    } catch (err) {
      showError(err.message);
      elements.globalBadge.textContent = "Scan Error";
      elements.globalBadge.className = "pill pill-danger";
    } finally {
      setBusy(allBtns, false);
    }
  }

  function clearAllResults() {
    clearError();
    elements.globalBadge.textContent = "Cleared";
    elements.globalBadge.className = "pill pill-neutral";

    elements.kpiTorValue.textContent = "Not checked";
    elements.kpiTorNote.textContent = "Ports 9050 & 9150 idle";
    elements.kpiDnsValue.textContent = "Not checked";
    elements.kpiDnsNote.textContent = `${DEFAULT_DOMAINS.length} default domains queued`;
    elements.kpiNodesValue.textContent = "Not checked";
    elements.kpiNodesNote.textContent = "Ready to probe authorities";

    setSummaryState(
      elements.torSummary,
      "Run a check to verify active Tor SOCKS5 proxy circuits."
    );
    setSummaryState(elements.dnsSummary, "No DNS comparison executed yet.");
    setSummaryState(elements.nodesSummary, "No authority probes executed yet.");

    elements.torCards.querySelectorAll(".badge").forEach((b) => {
      b.className = "badge badge-neutral";
      b.textContent = "Pending";
    });
    elements.torCards.querySelectorAll("dd").forEach((dd) => {
      dd.textContent = "—";
    });
    elements.torCards.querySelectorAll(".tor-card-msg").forEach((msg) => {
      msg.textContent = "Waiting for diagnostic run.";
    });

    elements.dnsTbody.innerHTML =
      '<tr><td colspan="5" class="empty-cell">Click "Analyze DNS" or "Run Full Diagnostic" to compare resolvers.</td></tr>';
    elements.nodesTbody.innerHTML =
      '<tr><td colspan="6" class="empty-cell">Click "Probe Authorities" or "Run Full Diagnostic" to test TCP reachability.</td></tr>';

    announce("Diagnostic results cleared from memory.");
  }

  elements.runAllBtn.addEventListener("click", runFullDiagnostic);
  elements.clearResultsBtn.addEventListener("click", clearAllResults);
  elements.runTorBtn.addEventListener("click", runTorCheck);
  elements.runDnsBtn.addEventListener("click", runDnsCheck);
  elements.runNodesBtn.addEventListener("click", runNodeProbe);

  elements.dnsForm.addEventListener("submit", (event) => {
    event.preventDefault();
    runDnsCheck();
  });

  elements.dnsResetBtn.addEventListener("click", () => {
    elements.domainsInput.value = DEFAULT_DOMAINS.join(", ");
    clearError();
    announce("Reset domain list to default baseline.");
  });

  elements.privacyBtn.addEventListener("click", () => {
    elements.privacyDialog.showModal();
  });

  elements.closeDialogBtn.addEventListener("click", () => {
    elements.privacyDialog.close();
  });
})();
