document.addEventListener("DOMContentLoaded", () => {
  const dashboardStatus = document.getElementById("dashboardStatus");
  const searchInput = document.getElementById("dashboardSearch");
  const searchPanel = document.getElementById("dashboardSearchResults");
  let searchTimer;
  let searchSequence = 0;
  let dashboardLoading = false;
  let dashboardReloadPending = false;

  const numberFormat = new Intl.NumberFormat();
  const riskOrder = ["Critical", "High", "Medium", "Low"];
  const riskColors = {
    Critical: "#f2383f",
    High: "#ff671e",
    Medium: "#ffbf2f",
    Low: "#25d28b"
  };
  let selectedPeriod = "all";
  const displayedCategories = [
    ["Phishing", ["Phishing Links"]],
    ["Impersonation", ["Brand Impersonation"]],
    ["Financial Fraud", ["Financial Fraud"]],
    ["Suspicious URLs", ["Suspicious URLs"]],
    ["Credential Requests", ["Credential Requests"]],
    ["Suspicious Urgency", ["Suspicious Urgency"]],
    ["Malicious Domains", ["Malicious Domains"]],
    ["Fake Job Offers", ["Fake Job Offers"]],
    ["Prize and Lottery Scams", ["Prize and Lottery Scams"]],
    ["Identity Theft", ["Identity Theft"]]
  ];

  async function getJson(url) {
    const response = await fetch(url, { headers: { Accept: "application/json" } });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(payload.error || `Request failed (${response.status})`);
    }
    return payload;
  }

  function setText(id, value) {
    document.getElementById(id).textContent = value;
  }

  function formatTimestamp(value) {
    if (!value) return "Time unavailable";
    const normalized = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(value)
      ? value
      : `${value.replace(" ", "T")}Z`;
    const date = new Date(normalized);
    if (Number.isNaN(date.getTime())) return value;
    return new Intl.DateTimeFormat(undefined, {
      dateStyle: "medium",
      timeStyle: "short"
    }).format(date);
  }

  function tagClass(risk) {
    return ({
      Critical: "critical-tag",
      High: "high-tag",
      Medium: "medium-tag",
      Low: "low-tag"
    })[risk] || "medium-tag";
  }

  function makeRiskTag(risk) {
    const tag = document.createElement("b");
    tag.className = `risk-tag ${tagClass(risk)}`;
    tag.textContent = risk || "Unknown";
    return tag;
  }

  function renderStats(stats) {
    setText("totalScans", numberFormat.format(stats.total_scans || 0));
    setText("threatsDetected", numberFormat.format(stats.threats_detected || 0));
    setText("safeMessages", numberFormat.format(stats.safe_messages || 0));
    setText("highRiskAlerts", numberFormat.format(stats.high_risk_alerts || 0));
    setText("riskTotalScans", numberFormat.format(stats.total_scans || 0));
  }

  function renderRiskDistribution(distribution) {
    let accumulated = 0;
    const segments = [];
    riskOrder.forEach(risk => {
      const percentage = Math.max(0, Number(distribution[risk]) || 0);
      const start = accumulated;
      accumulated = Math.min(100, accumulated + percentage);
      segments.push(`${riskColors[risk]} ${start}% ${accumulated}%`);
      setText(`risk${risk}`, `${percentage.toFixed(1)}%`);
    });

    const hasScans = riskOrder.some(risk => Number(distribution[risk]) > 0);
    document.getElementById("riskDonut").style.background = hasScans
      ? `conic-gradient(${segments.join(", ")})`
      : "conic-gradient(#30363a 0 100%)";
  }

  function renderThreatCategories(rows) {
    const categoryCounts = new Map();
    (Array.isArray(rows) ? rows : []).forEach(row => {
      const count = Number(row.count) || 0;
      const categories = String(row.threat_type || "").split(",").map(value => value.trim()).filter(Boolean);
      categories.forEach(category => {
        categoryCounts.set(category, (categoryCounts.get(category) || 0) + count);
      });
    });

    const categories = displayedCategories.map(([label, sources]) => [
      label,
      sources.reduce((sum, source) => sum + (categoryCounts.get(source) || 0), 0)
    ]);
    const bars = document.getElementById("threatBars");
    const axis = document.getElementById("threatAxis");
    bars.replaceChildren();

    const maximum = Math.max(...categories.map(([, count]) => count));
    const axisValues = [maximum, Math.round(maximum * 0.75), Math.round(maximum * 0.5), Math.round(maximum * 0.25), 0];
    axis.replaceChildren(...axisValues.map(value => {
      const label = document.createElement("span");
      label.textContent = numberFormat.format(value);
      return label;
    }));

    categories.forEach(([category, count]) => {
      const column = document.createElement("div");
      column.className = "bar-column dynamic-bar-column";
      column.style.width = `${100 / categories.length}%`;

      const value = document.createElement("b");
      value.textContent = numberFormat.format(count);
      const bar = document.createElement("i");
      bar.style.height = maximum ? `${Math.max(count ? 4 : 0, (count / maximum) * 100)}%` : "0%";
      bar.setAttribute("aria-label", `${category}: ${count}`);
      const label = document.createElement("small");
      label.textContent = category;
      column.append(value, bar, label);
      bars.appendChild(column);
    });
  }

  function emptyMessage(message) {
    const empty = document.createElement("div");
    empty.className = "dashboard-empty";
    empty.textContent = message;
    return empty;
  }

  function showSectionError(index) {
    if (index === 0) {
      ["totalScans", "threatsDetected", "safeMessages", "highRiskAlerts", "riskTotalScans"]
        .forEach(id => setText(id, "—"));
    } else if (index === 1) {
      ["riskCritical", "riskHigh", "riskMedium", "riskLow"].forEach(id => setText(id, "—"));
      document.getElementById("riskDonut").style.background = "conic-gradient(#30363a 0 100%)";
    } else if (index === 2) {
      document.getElementById("threatBars").replaceChildren(emptyMessage("Threat categories could not be loaded."));
    } else if (index === 3) {
      document.getElementById("recentScansRows").replaceChildren(emptyMessage("Recent scans could not be loaded."));
    } else if (index === 4) {
      document.getElementById("latestThreats").replaceChildren(emptyMessage("Latest threats could not be loaded."));
    }
  }

  function renderRecentScans(scans) {
    const container = document.getElementById("recentScansRows");
    container.replaceChildren();
    if (!Array.isArray(scans) || scans.length === 0) {
      container.appendChild(emptyMessage("No scans have been recorded yet."));
      return;
    }

    scans.forEach(scan => {
      const row = document.createElement("div");
      row.className = "table-row dashboard-row";
      const message = document.createElement("span");
      message.className = "message";
      message.textContent = scan.message || "(Empty message)";
      const channel = document.createElement("span");
      channel.textContent = scan.channel || "Unknown";
      const risk = document.createElement("span");
      risk.appendChild(makeRiskTag(scan.risk));
      const status = document.createElement("span");
      status.className = `scan-status ${scan.status === "Threat" ? "status-threat" : "status-safe"}`;
      status.textContent = scan.status || "Unknown";
      const time = document.createElement("time");
      time.textContent = formatTimestamp(scan.created_at);
      time.dateTime = scan.created_at || "";
      row.append(message, channel, risk, status, time);
      container.appendChild(row);
    });
  }

  function renderLatestThreats(threats) {
    const container = document.getElementById("latestThreats");
    container.replaceChildren();
    if (!Array.isArray(threats) || threats.length === 0) {
      container.appendChild(emptyMessage("No suspicious scans have been recorded."));
      return;
    }

    threats.forEach(threat => {
      const item = document.createElement("div");
      item.className = "threat-item";
      const symbol = document.createElement("span");
      symbol.className = `threat-symbol ${threat.risk === "Medium" ? "amber-symbol" : "red-symbol"}`;
      symbol.textContent = "!";
      const copy = document.createElement("div");
      copy.className = "threat-copy";
      const title = document.createElement("strong");
      title.textContent = threat.message || "Suspicious message";
      const detail = document.createElement("small");
      detail.textContent = threat.threat_type || "Threat category unavailable";
      copy.append(title, detail);
      const time = document.createElement("time");
      time.textContent = formatTimestamp(threat.created_at);
      time.dateTime = threat.created_at || "";
      item.append(symbol, copy, makeRiskTag(threat.risk), time);
      container.appendChild(item);
    });
  }

  async function loadDashboard() {
    if (dashboardLoading) {
      dashboardReloadPending = true;
      return;
    }
    const requestPeriod = selectedPeriod;
    dashboardLoading = true;
    dashboardStatus.hidden = false;
    dashboardStatus.classList.remove("is-error");
    dashboardStatus.textContent = "Loading dashboard data...";

    const requests = await Promise.allSettled([
      getJson(`/api/dashboard/stats?period=${selectedPeriod}`),
      getJson(`/api/dashboard/risk?period=${selectedPeriod}`),
      getJson(`/api/dashboard/threats?period=${selectedPeriod}`),
      getJson("/api/scans"),
      getJson("/api/threats")
    ]);
    const renderers = [renderStats, renderRiskDistribution, renderThreatCategories, renderRecentScans, renderLatestThreats];
    const errors = [];
    requests.forEach((request, index) => {
      if (request.status === "fulfilled") {
        try {
          renderers[index](request.value);
        } catch (error) {
          errors.push(error.message);
          showSectionError(index);
        }
      } else {
        errors.push(request.reason?.message || "A dashboard data request failed");
        showSectionError(index);
      }
    });

    if (errors.length) {
      dashboardStatus.hidden = false;
      dashboardStatus.classList.add("is-error");
      dashboardStatus.textContent = "Some dashboard data could not be loaded. Check the Flask server and reload to retry.";
      console.error("TRUSTLENS dashboard load errors:", errors);
    } else {
      dashboardStatus.hidden = true;
    }
    dashboardLoading = false;
    if (dashboardReloadPending || requestPeriod !== selectedPeriod) {
      dashboardReloadPending = false;
      loadDashboard();
    }
  }

  function setSearchMessage(message, isError = false) {
    searchPanel.replaceChildren();
    searchPanel.classList.toggle("is-error", isError);
    const note = document.createElement("p");
    note.className = "search-note";
    note.textContent = message;
    searchPanel.appendChild(note);
    searchPanel.hidden = false;
    searchInput.setAttribute("aria-expanded", "true");
  }

  function renderSearchResults(payload) {
    const results = Array.isArray(payload.results) ? payload.results : [];
    searchPanel.replaceChildren();
    searchPanel.classList.remove("is-error");
    if (!results.length) {
      setSearchMessage("No matching scans found.");
      return;
    }

    const heading = document.createElement("p");
    heading.className = "search-note";
    heading.textContent = `${numberFormat.format(payload.count ?? results.length)} matching scan(s)`;
    searchPanel.appendChild(heading);
    results.forEach(result => {
      const item = document.createElement("div");
      item.className = "search-result-item";
      const message = document.createElement("strong");
      message.textContent = result.message || "(Empty message)";
      const meta = document.createElement("span");
      meta.textContent = [result.channel, result.risk, result.status, formatTimestamp(result.created_at)]
        .filter(Boolean).join(" · ");
      item.append(message, meta);
      searchPanel.appendChild(item);
    });
    searchPanel.hidden = false;
    searchInput.setAttribute("aria-expanded", "true");
  }

  async function searchScans() {
    const query = searchInput.value.trim();
    const sequence = ++searchSequence;
    if (!query) {
      setSearchMessage("Enter a term to search your scan history.");
      return;
    }

    setSearchMessage("Searching scans...");
    try {
      const payload = await getJson(`/api/search?${new URLSearchParams({ q: query })}`);
      if (sequence === searchSequence) renderSearchResults(payload);
    } catch (error) {
      if (sequence === searchSequence) {
        setSearchMessage("Search is unavailable. Check the Flask server and try again.", true);
      }
    }
  }

  searchInput.addEventListener("focus", () => {
    if (!searchInput.value.trim()) setSearchMessage("Enter a term to search your scan history.");
  });
  document.querySelectorAll(".dashboard-period").forEach(filter => {
    filter.addEventListener("change", () => {
      selectedPeriod = filter.value;
      document.querySelectorAll(".dashboard-period").forEach(other => { other.value = selectedPeriod; });
      loadDashboard();
    });
  });
  searchInput.addEventListener("input", () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(searchScans, 250);
  });
  searchInput.addEventListener("keydown", event => {
    if (event.key === "Enter") {
      clearTimeout(searchTimer);
      searchScans();
    } else if (event.key === "Escape") {
      searchPanel.hidden = true;
      searchInput.setAttribute("aria-expanded", "false");
    }
  });
  document.addEventListener("click", event => {
    if (!searchPanel.contains(event.target) && !searchInput.contains(event.target)) {
      searchPanel.hidden = true;
      searchInput.setAttribute("aria-expanded", "false");
    }
  });

  loadDashboard();
  window.addEventListener("focus", loadDashboard);
});
