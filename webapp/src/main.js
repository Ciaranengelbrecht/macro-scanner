import { analyzeFile } from "./lib/analyzer.js";
import { formatNumber, formatFileSize, escapeHtml, debounce } from "./lib/utils.js";

// State
const state = {
  isBusy: false,
  results: [],
  currentIndex: -1,
  elements: null,
};

// Initialize DOM elements - called after DOM is ready
function initElements() {
  state.elements = {
    // Upload
    fileInput: document.getElementById("file-input"),
    dropArea: document.getElementById("drop-area"),
    fileName: document.getElementById("file-name"),
    
    // Batch summary
    batchSummary: document.getElementById("batch-summary"),
    batchStatus: document.getElementById("batch-status"),
    batchCount: document.getElementById("batch-count"),
    exportJson: document.getElementById("export-json"),
    exportHtml: document.getElementById("export-html"),
    
    // Navigation
    currentFileName: document.getElementById("current-file-name"),
    resultPosition: document.getElementById("result-position"),
    prevResult: document.getElementById("prev-result"),
    nextResult: document.getElementById("next-result"),
    
    // Cards
    riskCard: document.getElementById("risk-card"),
    riskLevel: document.getElementById("risk-level"),
    riskScore: document.getElementById("risk-score"),
    confidenceBadge: document.getElementById("confidence-badge"),
    docType: document.getElementById("doc-type"),
    moduleCount: document.getElementById("module-count"),
    statusText: document.getElementById("status-text"),
    progress: document.getElementById("progress"),
    progressText: document.getElementById("progress-text"),
    
    // Verdict card
    verdictCard: document.getElementById("verdict-card"),
    verdictText: document.getElementById("verdict-text"),
    verdictIcon: document.getElementById("verdict-icon"),
    verdictReason: document.getElementById("verdict-reason"),
    confidenceScore: document.getElementById("confidence-score"),
    
    // Triggers & indicators
    autoList: document.getElementById("auto-list"),
    autoCount: document.getElementById("auto-count"),
    suspiciousList: document.getElementById("suspicious-list"),
    suspiciousCount: document.getElementById("suspicious-count"),
    
    // Legitimate patterns
    legitimateList: document.getElementById("legitimate-list"),
    legitimateCount: document.getElementById("legitimate-count"),
    
    // IOCs
    iocPanel: document.getElementById("ioc-panel"),
    iocGrid: document.getElementById("ioc-grid"),
    iocCount: document.getElementById("ioc-count"),
    
    // MITRE
    mitrePanel: document.getElementById("mitre-panel"),
    mitreList: document.getElementById("mitre-list"),
    mitreCount: document.getElementById("mitre-count"),
    
    // Heuristics
    heuristics: document.getElementById("heuristics"),
    
    // Code & log
    codePreview: document.getElementById("code-preview"),
    logOutput: document.getElementById("log-output"),
    copyCode: document.getElementById("copy-code"),
    copyLog: document.getElementById("copy-log"),
    
    // Errors
    errorPanel: document.getElementById("error-panel"),
    errorList: document.getElementById("error-list"),
    
    // Actions
    resetBtn: document.getElementById("reset-btn"),
    themeToggle: document.getElementById("theme-toggle"),
    
    // Templates
    pillTemplate: document.getElementById("pill-template"),
    iocGroupTemplate: document.getElementById("ioc-group-template"),
    mitreItemTemplate: document.getElementById("mitre-item-template"),
  };
  
  // Verify critical elements exist
  const critical = ["fileInput", "dropArea", "batchSummary"];
  for (const name of critical) {
    if (!state.elements[name]) {
      console.error(`MacroChecker: Critical element "${name}" not found in DOM`);
    }
  }
}

// IOC type labels
const IOC_LABELS = {
  urls: { label: "URLs", icon: "🔗" },
  ipv4: { label: "IP Addresses", icon: "🌐" },
  domains: { label: "Domains", icon: "🌍" },
  emails: { label: "Email Addresses", icon: "📧" },
  filePaths: { label: "File Paths", icon: "📁" },
  registryKeys: { label: "Registry Keys", icon: "🔑" },
  base64Blobs: { label: "Base64 Blobs", icon: "📦" },
  hexStrings: { label: "Hex Strings", icon: "🔢" },
};

// Initialize theme
function initTheme() {
  const savedTheme = localStorage.getItem("macrochecker-theme");
  if (savedTheme) {
    document.documentElement.setAttribute("data-theme", savedTheme);
  } else if (window.matchMedia("(prefers-color-scheme: light)").matches) {
    document.documentElement.setAttribute("data-theme", "light");
  }
}

function toggleTheme() {
  const current = document.documentElement.getAttribute("data-theme");
  const next = current === "light" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", next);
  localStorage.setItem("macrochecker-theme", next);
}

// Collapsible panels
function initCollapsibles() {
  document.querySelectorAll(".collapsible-trigger").forEach((trigger) => {
    trigger.addEventListener("click", () => {
      const expanded = trigger.getAttribute("aria-expanded") === "true";
      trigger.setAttribute("aria-expanded", !expanded);
      const contentId = trigger.getAttribute("aria-controls");
      const content = document.getElementById(contentId);
      if (content) {
        content.classList.toggle("collapsed", expanded);
      }
    });
  });
}

function preventDefaults(event) {
  event.preventDefault();
  event.stopPropagation();
}

function setBusy(isBusy) {
  state.isBusy = isBusy;
  state.elements.fileInput.disabled = isBusy;
  if (isBusy) {
    state.elements.dropArea.classList.add("dragover");
  } else {
    state.elements.dropArea.classList.remove("dragover");
  }
}

async function handleFiles(files) {
  const fileList = Array.from(files || []);
  if (!fileList.length) return;
  
  state.elements.fileName.textContent =
    fileList.length === 1 
      ? fileList[0].name 
      : `${fileList.length} files selected`;
  
  await analyzeBatch(fileList);
}

async function analyzeBatch(fileList) {
  resetResults();
  setBusy(true);
  updateExportButtons();
  renderSummary();
  
  try {
    for (let index = 0; index < fileList.length; index += 1) {
      const file = fileList[index];
      const result = await analyzeSingleFile(file, index, fileList.length);
      state.results.push({ fileName: file.name, fileSize: file.size, result });
      renderSummary();
      
      if (state.currentIndex === -1) {
        selectResult(0);
      } else {
        highlightActiveSummary();
      }
      
      // Allow GC between files
      await new Promise((resolve) => requestAnimationFrame(resolve));
    }
  } finally {
    setBusy(false);
    updateExportButtons();
    
    if (!state.results.length) {
      state.elements.batchStatus.textContent = "Upload files to begin analysis";
      clearDetailView();
    } else if (state.currentIndex === -1) {
      selectResult(0);
    }
  }
}

async function analyzeSingleFile(file, fileIndex, total) {
  let lastOverall = 0;
  const updateOverall = (pct) => {
    const overall = Math.min(99, Math.round(((fileIndex + pct / 100) / total) * 100));
    lastOverall = overall;
    updateProgress(`(${fileIndex + 1}/${total}) ${file.name}`, overall);
  };

  updateOverall(0);
  try {
    return await analyzeFile(file, (pct, message) => {
      updateOverall(pct);
      if (message) {
        state.elements.statusText.textContent = message;
      }
    });
  } catch (error) {
    return {
      path: file.name,
      docType: "Unknown",
      macroModules: 0,
      riskScore: 0,
      riskLevel: "Minimal",
      autoTriggers: [],
      suspiciousHits: [],
      heuristics: {},
      errors: [error?.message || String(error)],
      log: [],
      rawCode: "",
      iocs: {},
      mitreTechniques: [],
      confidence: "low",
      analyzedAt: new Date().toISOString(),
    };
  } finally {
    const percentComplete = Math.round(((fileIndex + 1) / total) * 100);
    updateProgress(`Processed ${fileIndex + 1} of ${total}`, Math.max(lastOverall, percentComplete));
  }
}

function updateProgress(message, percent) {
  if (typeof percent === "number") {
    state.elements.progress.value = percent;
    state.elements.progressText.textContent = `${percent}%`;
  }
  if (message) {
    state.elements.statusText.textContent = message;
  }
}

function clearDetailView() {
  state.elements.autoList.innerHTML = "";
  state.elements.suspiciousList.innerHTML = "";
  state.elements.legitimateList.innerHTML = "";
  state.elements.heuristics.innerHTML = "";
  state.elements.codePreview.textContent = "";
  state.elements.logOutput.textContent = "";
  state.elements.errorList.innerHTML = "";
  state.elements.iocGrid.innerHTML = "";
  state.elements.mitreList.innerHTML = "";
  
  // Verdict card
  state.elements.verdictText.textContent = "—";
  state.elements.verdictIcon.textContent = "❓";
  state.elements.verdictReason.textContent = "Upload a file to analyze";
  state.elements.verdictCard.setAttribute("data-verdict", "");
  state.elements.confidenceScore.textContent = "Confidence: —";
  
  // Risk card
  state.elements.riskLevel.textContent = "—";
  state.elements.riskScore.textContent = "Score: 0";
  state.elements.riskCard.setAttribute("data-risk", "");
  state.elements.confidenceBadge.textContent = "—";
  state.elements.confidenceBadge.setAttribute("data-confidence", "low");
  state.elements.docType.textContent = "Unknown";
  state.elements.moduleCount.textContent = "Macro modules: 0";
  
  state.elements.autoCount.textContent = "0";
  state.elements.suspiciousCount.textContent = "0";
  state.elements.legitimateCount.textContent = "0";
  state.elements.iocCount.textContent = "0";
  state.elements.mitreCount.textContent = "0";
  
  state.elements.errorPanel.hidden = true;
}

function renderDetail(result) {
  if (!result) {
    clearDetailView();
    return;
  }
  
  // Verdict card (primary result)
  const verdict = result.verdict || { verdict: "Unknown", reason: "Analysis incomplete", icon: "❓", color: "#9aa5c2" };
  state.elements.verdictText.textContent = verdict.verdict;
  state.elements.verdictIcon.textContent = verdict.icon || "❓";
  state.elements.verdictReason.textContent = verdict.reason || "";
  state.elements.verdictCard.setAttribute("data-verdict", verdict.verdict.toLowerCase().replace(/\s+/g, "-"));
  
  // Confidence details
  const confidenceDetails = result.confidenceDetails || { level: "low", score: 0, factors: [] };
  const confidencePercent = Math.min(100, Math.max(0, confidenceDetails.score));
  state.elements.confidenceScore.textContent = `Confidence: ${confidencePercent}%`;
  state.elements.confidenceScore.title = confidenceDetails.factors?.join(", ") || "";
  
  // Risk card
  state.elements.riskLevel.textContent = result.riskLevel;
  state.elements.riskScore.textContent = `Score: ${formatNumber(result.riskScore || 0)}`;
  state.elements.riskCard.setAttribute("data-risk", result.riskLevel.toLowerCase());
  
  // Confidence badge
  const confidence = result.confidence || "low";
  state.elements.confidenceBadge.textContent = `${confidence.charAt(0).toUpperCase() + confidence.slice(1)} confidence`;
  state.elements.confidenceBadge.setAttribute("data-confidence", confidence);
  
  // Document info
  state.elements.docType.textContent = result.docType;
  state.elements.moduleCount.textContent = `Macro modules: ${result.macroModules}`;
  
  // Triggers and indicators
  renderPillList(state.elements.autoList, result.autoTriggers);
  state.elements.autoCount.textContent = String(result.autoTriggers?.length || 0);
  
  renderPillList(state.elements.suspiciousList, result.suspiciousHits, true);
  state.elements.suspiciousCount.textContent = String(result.suspiciousHits?.length || 0);
  state.elements.suspiciousCount.classList.toggle("danger", (result.suspiciousHits?.length || 0) > 0);
  
  // Legitimate patterns
  const legitimateLabels = result.legitimatePatterns?.map(p => p.label) || [];
  renderPillList(state.elements.legitimateList, legitimateLabels, false, "safe");
  state.elements.legitimateCount.textContent = String(legitimateLabels.length);
  state.elements.legitimateCount.classList.toggle("safe", legitimateLabels.length > 0);
  
  // IOCs
  renderIOCs(result.iocs);
  const iocTotal = result.iocs 
    ? Object.values(result.iocs).reduce((sum, arr) => sum + arr.length, 0) 
    : 0;
  state.elements.iocCount.textContent = String(iocTotal);
  
  // MITRE
  renderMitre(result.mitreTechniques);
  state.elements.mitreCount.textContent = String(result.mitreTechniques?.length || 0);
  
  // Heuristics
  renderHeuristics(result.heuristics);
  
  // Code
  renderCode(result.rawCode);
  
  // Log
  renderLog(result.log);
  
  // Errors
  renderErrors(result.errors);
}

function renderPillList(container, items, addSeverity = false, variant = null) {
  container.innerHTML = "";
  
  if (!items || !items.length) {
    return;
  }
  
  items.forEach((value) => {
    const pill = state.elements.pillTemplate.content.cloneNode(true);
    const li = pill.querySelector(".pill");
    li.textContent = value;
    
    // Apply variant class (e.g., "safe" for legitimate patterns)
    if (variant) {
      li.classList.add(`pill-${variant}`);
    }
    
    if (addSeverity) {
      // Determine severity based on keywords
      const lower = value.toLowerCase();
      if (lower.includes("powershell") || lower.includes("shellcode") || 
          lower.includes("virtual") || lower.includes("createthread") ||
          lower.includes("download") || lower.includes("encoded")) {
        li.classList.add("severity-critical");
      } else if (lower.includes("shell") || lower.includes("wmi") || 
                 lower.includes("registry") || lower.includes("http")) {
        li.classList.add("severity-high");
      } else if (lower.includes("chr") || lower.includes("base64") ||
                 lower.includes("obfusc")) {
        li.classList.add("severity-medium");
      }
    }
    
    container.appendChild(pill);
  });
}

function renderIOCs(iocs) {
  state.elements.iocGrid.innerHTML = "";
  
  if (!iocs) return;
  
  Object.entries(iocs).forEach(([type, values]) => {
    if (!values || values.length === 0) return;
    
    const info = IOC_LABELS[type] || { label: type, icon: "📋" };
    const group = state.elements.iocGroupTemplate.content.cloneNode(true);
    
    const title = group.querySelector(".ioc-group-title");
    title.textContent = `${info.icon} ${info.label} (${values.length})`;
    
    const list = group.querySelector(".ioc-list");
    values.slice(0, 10).forEach((val) => {
      const li = document.createElement("li");
      li.textContent = val;
      list.appendChild(li);
    });
    
    if (values.length > 10) {
      const li = document.createElement("li");
      li.textContent = `... and ${values.length - 10} more`;
      li.style.color = "var(--text-muted)";
      li.style.fontStyle = "italic";
      list.appendChild(li);
    }
    
    state.elements.iocGrid.appendChild(group);
  });
}

function renderMitre(techniques) {
  state.elements.mitreList.innerHTML = "";
  
  if (!techniques || !techniques.length) return;
  
  techniques.forEach((tech) => {
    const item = state.elements.mitreItemTemplate.content.cloneNode(true);
    item.querySelector(".mitre-id").textContent = tech.technique;
    item.querySelector(".mitre-name").textContent = tech.name;
    item.querySelector(".mitre-tactic").textContent = tech.tactic;
    state.elements.mitreList.appendChild(item);
  });
}

function renderHeuristics(heuristics = {}) {
  state.elements.heuristics.innerHTML = "";
  
  const formatValue = (key, value) => {
    if (typeof value === "boolean") {
      return { text: value ? "Yes" : "No", className: value ? "true" : "false" };
    }
    if (typeof value === "number") {
      return { text: formatNumber(value), className: "" };
    }
    return { text: String(value), className: "" };
  };
  
  const friendlyLabels = {
    LineCount: "Line Count",
    AverageLineLength: "Avg Line Length",
    Entropy: "Code Entropy",
    LongBase64Detected: "Base64 Payload",
    BinaryBytesDetected: "Binary Bytes",
    AutoTriggerCount: "Auto Triggers",
    SuspiciousHitCount: "Suspicious Hits",
    HexBlobCount: "Hex Blobs",
    ChrCallCount: "Chr() Calls",
    ChrConcatChains: "Chr Chains",
    Excel4Indicators: "Excel 4.0 Refs",
    DerivedIndicatorHits: "Derived Hits",
    AutomationSecurityLowered: "Security Lowered",
    EventsDisabled: "Events Disabled",
    IOCsFound: "IOCs Found",
    CriticalIndicators: "Critical Indicators",
    LegitimatePatterns: "Legitimate Patterns",
    LegitimateScore: "Legitimate Score",
    MaliciousCombos: "Malicious Combos",
  };
  
  Object.entries(heuristics).forEach(([key, value]) => {
    const dt = document.createElement("dt");
    dt.textContent = friendlyLabels[key] || key;
    
    const dd = document.createElement("dd");
    const formatted = formatValue(key, value);
    dd.textContent = formatted.text;
    if (formatted.className) {
      dd.classList.add(formatted.className);
    }
    
    state.elements.heuristics.append(dt, dd);
  });
}

function renderCode(code = "") {
  const maxLength = 100000;
  const truncated = code.length > maxLength;
  state.elements.codePreview.textContent = truncated 
    ? code.substring(0, maxLength) + "\n\n... (truncated - use Copy button for full code)"
    : code;
}

function renderLog(log = []) {
  state.elements.logOutput.textContent = log.join("\n");
}

function renderErrors(errors = []) {
  state.elements.errorList.innerHTML = "";
  
  if (!errors || !errors.length) {
    state.elements.errorPanel.hidden = true;
    return;
  }
  
  state.elements.errorPanel.hidden = false;
  errors.forEach((error) => {
    const li = document.createElement("li");
    li.textContent = error;
    state.elements.errorList.appendChild(li);
  });
}

function resetResults() {
  state.results = [];
  state.currentIndex = -1;
  state.elements.batchSummary.innerHTML = "";
  state.elements.batchStatus.textContent = "Upload files to begin analysis";
  state.elements.batchCount.textContent = "0 files";
  state.elements.currentFileName.textContent = "No file selected";
  state.elements.resultPosition.textContent = "0 / 0";
  updateNavButtons();
  clearDetailView();
}

function resetUI() {
  state.elements.fileInput.value = "";
  state.elements.fileName.textContent = "No file selected";
  state.elements.progress.value = 0;
  state.elements.progressText.textContent = "0%";
  state.elements.statusText.textContent = "Ready";
  resetResults();
  updateExportButtons();
}

function renderSummary() {
  const container = state.elements.batchSummary;
  container.innerHTML = "";
  
  if (!state.results.length) {
    state.elements.batchStatus.textContent = "Upload files to begin analysis";
    state.elements.batchCount.textContent = "0 files";
    return;
  }

  const verdictCounts = { Clean: 0, "Likely Safe": 0, "Needs Review": 0, Suspicious: 0, Malicious: 0, Unknown: 0 };

  state.results.forEach((entry, index) => {
    const verdict = entry.result.verdict?.verdict || "Unknown";
    const verdictIcon = entry.result.verdict?.icon || "❓";
    const level = entry.result.riskLevel || "Minimal";
    verdictCounts[verdict] = (verdictCounts[verdict] || 0) + 1;
    
    const item = document.createElement("button");
    item.type = "button";
    item.className = "summary-item";
    item.setAttribute("role", "listitem");
    item.style.animationDelay = `${index * 0.05}s`;
    
    item.innerHTML = `
      <span class="summary-filename">${escapeHtml(entry.fileName)}</span>
      <span class="summary-doctype">${escapeHtml(entry.result.docType)} · ${formatFileSize(entry.fileSize)}</span>
      <span class="summary-verdict ${verdictClass(verdict)}">
        ${verdictIcon} ${verdict}
      </span>
    `;
    
    item.addEventListener("click", () => selectResult(index));
    container.appendChild(item);
  });

  highlightActiveSummary();

  // Update status text with verdict counts
  const summaryParts = Object.entries(verdictCounts)
    .filter(([, count]) => count > 0)
    .map(([label, count]) => `${count} ${label}`);
  
  state.elements.batchStatus.textContent = summaryParts.join(" · ");
  state.elements.batchCount.textContent = `${state.results.length} file${state.results.length !== 1 ? "s" : ""}`;
}

function riskClass(level = "") {
  return level.toLowerCase();
}

function verdictClass(verdict = "") {
  return verdict.toLowerCase().replace(/\s+/g, "-");
}

function selectResult(index) {
  if (index < 0 || index >= state.results.length) return;
  
  state.currentIndex = index;
  const entry = state.results[index];
  
  state.elements.currentFileName.textContent = entry.fileName;
  state.elements.resultPosition.textContent = `${index + 1} / ${state.results.length}`;
  
  renderDetail(entry.result);
  highlightActiveSummary();
  updateNavButtons();
}

function highlightActiveSummary() {
  const children = state.elements.batchSummary.querySelectorAll(".summary-item");
  children.forEach((child, idx) => {
    child.classList.toggle("active", idx === state.currentIndex);
  });
}

function updateNavButtons() {
  const total = state.results.length;
  state.elements.prevResult.disabled = total === 0 || state.currentIndex <= 0;
  state.elements.nextResult.disabled = total === 0 || state.currentIndex >= total - 1;
}

function updateExportButtons() {
  const hasResults = state.results.length > 0;
  state.elements.exportJson.disabled = !hasResults;
  state.elements.exportHtml.disabled = !hasResults;
}

function getCurrentResult() {
  if (state.currentIndex < 0) return null;
  return state.results[state.currentIndex]?.result || null;
}

// Export functions
function exportToJson() {
  if (!state.results.length) return;
  
  const data = {
    exportedAt: new Date().toISOString(),
    totalFiles: state.results.length,
    results: state.results.map(({ fileName, fileSize, result }) => ({
      fileName,
      fileSize,
      ...result,
    })),
  };
  
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  downloadBlob(blob, `macrochecker-report-${formatTimestamp()}.json`);
}

function exportToHtml() {
  if (!state.results.length) return;
  
  const html = generateHtmlReport();
  const blob = new Blob([html], { type: "text/html" });
  downloadBlob(blob, `macrochecker-report-${formatTimestamp()}.html`);
}

function generateHtmlReport() {
  const riskColors = {
    Critical: "#cf222e",
    High: "#bc4c00",
    Medium: "#9a6700",
    Low: "#1a7f37",
    Minimal: "#656d76",
  };
  
  let filesHtml = state.results.map(({ fileName, result }, index) => {
    const triggersHtml = result.autoTriggers?.length 
      ? result.autoTriggers.map(t => `<span class="tag">${escapeHtml(t)}</span>`).join(" ")
      : "<em>None</em>";
    
    const indicatorsHtml = result.suspiciousHits?.length
      ? result.suspiciousHits.map(t => `<span class="tag danger">${escapeHtml(t)}</span>`).join(" ")
      : "<em>None</em>";
    
    const iocHtml = result.iocs 
      ? Object.entries(result.iocs)
          .filter(([, vals]) => vals.length > 0)
          .map(([type, vals]) => `
            <div class="ioc-section">
              <strong>${type}</strong>: ${vals.slice(0, 5).map(v => `<code>${escapeHtml(v)}</code>`).join(", ")}
              ${vals.length > 5 ? `<em>+${vals.length - 5} more</em>` : ""}
            </div>
          `).join("")
      : "";
    
    return `
      <div class="file-result" id="file-${index}">
        <h3>
          <span class="risk-badge" style="background: ${riskColors[result.riskLevel] || "#656d76"}">${result.riskLevel}</span>
          ${escapeHtml(fileName)}
        </h3>
        <table>
          <tr><th>Document Type</th><td>${escapeHtml(result.docType)}</td></tr>
          <tr><th>Risk Score</th><td>${result.riskScore}</td></tr>
          <tr><th>Macro Modules</th><td>${result.macroModules}</td></tr>
          <tr><th>Confidence</th><td>${result.confidence || "low"}</td></tr>
        </table>
        <h4>Auto-run Triggers</h4>
        <div>${triggersHtml}</div>
        <h4>Suspicious Indicators</h4>
        <div>${indicatorsHtml}</div>
        ${iocHtml ? `<h4>IOCs</h4>${iocHtml}` : ""}
        ${result.errors?.length ? `<h4>Errors</h4><ul class="errors">${result.errors.map(e => `<li>${escapeHtml(e)}</li>`).join("")}</ul>` : ""}
      </div>
    `;
  }).join("\n");
  
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>MacroChecker Analysis Report - ${new Date().toLocaleDateString()}</title>
  <style>
    :root { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; }
    body { max-width: 900px; margin: 0 auto; padding: 20px; background: #f5f5f5; color: #333; }
    h1 { border-bottom: 2px solid #333; padding-bottom: 10px; }
    .summary { background: #fff; padding: 20px; border-radius: 8px; margin-bottom: 20px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
    .file-result { background: #fff; padding: 20px; border-radius: 8px; margin-bottom: 16px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
    .file-result h3 { margin-top: 0; display: flex; align-items: center; gap: 12px; }
    .risk-badge { color: white; padding: 4px 10px; border-radius: 4px; font-size: 12px; font-weight: 600; }
    table { width: 100%; border-collapse: collapse; margin: 16px 0; }
    th, td { padding: 8px; text-align: left; border-bottom: 1px solid #eee; }
    th { width: 150px; color: #666; }
    .tag { display: inline-block; padding: 4px 8px; background: #e1e4e8; border-radius: 4px; margin: 2px; font-size: 12px; }
    .tag.danger { background: #ffeef0; color: #cf222e; }
    .ioc-section { margin: 8px 0; }
    code { background: #f0f0f0; padding: 2px 6px; border-radius: 3px; font-size: 12px; }
    .errors { color: #cf222e; }
    @media print { body { background: white; } .file-result, .summary { box-shadow: none; border: 1px solid #ddd; } }
  </style>
</head>
<body>
  <h1>🔍 MacroChecker Analysis Report</h1>
  <div class="summary">
    <p><strong>Generated:</strong> ${new Date().toLocaleString()}</p>
    <p><strong>Files Analyzed:</strong> ${state.results.length}</p>
    <p><strong>Summary:</strong> ${Object.entries(
      state.results.reduce((acc, { result }) => {
        acc[result.riskLevel] = (acc[result.riskLevel] || 0) + 1;
        return acc;
      }, {})
    ).map(([k, v]) => `${v} ${k}`).join(", ")}</p>
  </div>
  ${filesHtml}
  <footer style="text-align: center; color: #666; margin-top: 40px; padding-top: 20px; border-top: 1px solid #ddd;">
    <p>Generated by MacroChecker Web</p>
  </footer>
</body>
</html>`;
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function formatTimestamp() {
  const now = new Date();
  return `${now.getFullYear()}${String(now.getMonth() + 1).padStart(2, "0")}${String(now.getDate()).padStart(2, "0")}-${String(now.getHours()).padStart(2, "0")}${String(now.getMinutes()).padStart(2, "0")}`;
}

async function copyToClipboard(text, button, originalText) {
  try {
    await navigator.clipboard.writeText(text);
    button.innerHTML = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="20 6 9 17 4 12"></polyline></svg> Copied!`;
    setTimeout(() => {
      button.innerHTML = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg> ${originalText}`;
    }, 2000);
  } catch (error) {
    console.error("Clipboard unavailable", error);
  }
}

// Event listeners
function initEventListeners() {
  // Drag and drop
  ["dragenter", "dragover", "dragleave", "drop"].forEach((eventName) => {
    state.elements.dropArea.addEventListener(eventName, preventDefaults, false);
  });

  ["dragenter", "dragover"].forEach((eventName) => {
    state.elements.dropArea.addEventListener(eventName, () => {
      state.elements.dropArea.classList.add("dragover");
    }, false);
  });

  ["dragleave", "drop"].forEach((eventName) => {
    state.elements.dropArea.addEventListener(eventName, () => {
      if (!state.isBusy) {
        state.elements.dropArea.classList.remove("dragover");
      }
    }, false);
  });

  state.elements.dropArea.addEventListener("drop", (event) => {
    handleFiles(event.dataTransfer.files);
  });
  
  // Click on drop area to open file dialog (but not if clicking the browse button itself)
  state.elements.dropArea.addEventListener("click", (event) => {
    // Don't trigger if clicking directly on the file input or browse button
    if (event.target === state.elements.fileInput || event.target.closest(".browse-btn")) {
      return;
    }
    state.elements.fileInput.click();
  });

  state.elements.fileInput.addEventListener("change", (event) => {
    handleFiles(event.target.files);
  });

  // Buttons
  state.elements.resetBtn.addEventListener("click", resetUI);
  state.elements.themeToggle.addEventListener("click", toggleTheme);

  state.elements.prevResult.addEventListener("click", () => {
    if (state.currentIndex > 0) {
      selectResult(state.currentIndex - 1);
    }
  });

  state.elements.nextResult.addEventListener("click", () => {
    if (state.currentIndex < state.results.length - 1) {
      selectResult(state.currentIndex + 1);
    }
  });

  state.elements.copyLog.addEventListener("click", () => {
    const current = getCurrentResult();
    if (!current) return;
    copyToClipboard(current.log.join("\n"), state.elements.copyLog, "Copy");
  });

  state.elements.copyCode.addEventListener("click", () => {
    const current = getCurrentResult();
    if (!current || !current.rawCode) return;
    copyToClipboard(current.rawCode, state.elements.copyCode, "Copy");
  });

  state.elements.exportJson.addEventListener("click", exportToJson);
  state.elements.exportHtml.addEventListener("click", exportToHtml);

  // Keyboard navigation
  document.addEventListener("keydown", (event) => {
    if (event.target.tagName === "INPUT" || event.target.tagName === "TEXTAREA") return;
    
    if (event.key === "ArrowLeft" && state.currentIndex > 0) {
      selectResult(state.currentIndex - 1);
    } else if (event.key === "ArrowRight" && state.currentIndex < state.results.length - 1) {
      selectResult(state.currentIndex + 1);
    }
  });
}

// Initialize
function init() {
  initElements();
  initTheme();
  initCollapsibles();
  initEventListeners();
  resetUI();
}

// Ensure DOM is ready before initializing
if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init);
} else {
  init();
}
