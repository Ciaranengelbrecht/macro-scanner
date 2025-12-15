import { RISK_LEVELS, IOC_PATTERNS, CATEGORY_INFO } from "./rules.js";

export function timestamp(message) {
  const now = new Date();
  return `[${now.toLocaleTimeString()}] ${message}`;
}

export function computeEntropy(text) {
  if (!text) return 0;
  const counts = new Map();
  for (const char of text) {
    counts.set(char, (counts.get(char) || 0) + 1);
  }
  let entropy = 0;
  const length = text.length;
  counts.forEach((count) => {
    const p = count / length;
    entropy -= p * Math.log2(p);
  });
  return Number(entropy.toFixed(2));
}

export function applyRules(text, rules) {
  const hits = [];
  const matches = [];
  let score = 0;
  for (const rule of rules) {
    if (rule.pattern.test(text)) {
      hits.push(rule.label);
      matches.push({
        label: rule.label,
        weight: rule.weight,
        severity: rule.severity || "medium",
        category: rule.category || "unknown",
      });
      score += rule.weight;
    }
  }
  return { hits, matches, score };
}

export function determineRisk(score) {
  for (const level of RISK_LEVELS) {
    if (score >= level.min) {
      return level.label;
    }
  }
  return "Minimal";
}

export function getRiskColor(level) {
  const found = RISK_LEVELS.find(l => l.label === level);
  return found?.color || "#9aa5c2";
}

export function getRiskDescription(level) {
  const found = RISK_LEVELS.find(l => l.label === level);
  return found?.description || "No description available";
}

export function formatNumber(value) {
  return new Intl.NumberFormat().format(value);
}

export function extensionOf(name) {
  const idx = name.lastIndexOf(".");
  return idx === -1 ? "" : name.slice(idx).toLowerCase();
}

export function extractIOCs(code) {
  const iocs = {
    urls: [],
    ipv4: [],
    domains: [],
    emails: [],
    filePaths: [],
    registryKeys: [],
    base64Blobs: [],
    hexStrings: [],
  };

  // Extract URLs
  const urlMatches = code.match(IOC_PATTERNS.urls) || [];
  iocs.urls = [...new Set(urlMatches.map(u => u.replace(/['")\]>]+$/, '')))];

  // Extract IPv4 addresses (exclude common false positives like version numbers)
  const ipMatches = code.match(IOC_PATTERNS.ipv4) || [];
  iocs.ipv4 = [...new Set(ipMatches.filter(ip => {
    // Filter out version-like patterns
    if (/^\d+\.\d+\.\d+\.\d+$/.test(ip)) {
      const parts = ip.split('.').map(Number);
      // Skip if looks like a version (all small numbers)
      if (parts.every(p => p < 20)) return false;
      return true;
    }
    return false;
  }))];

  // Extract domains
  const domainMatches = code.match(IOC_PATTERNS.domains) || [];
  iocs.domains = [...new Set(domainMatches.filter(d => !iocs.urls.some(u => u.includes(d))))];

  // Extract emails
  const emailMatches = code.match(IOC_PATTERNS.emails) || [];
  iocs.emails = [...new Set(emailMatches)];

  // Extract file paths
  const pathMatches = code.match(IOC_PATTERNS.filePaths) || [];
  iocs.filePaths = [...new Set(pathMatches.filter(p => p.length > 5))].slice(0, 20);

  // Extract registry keys
  const regMatches = code.match(IOC_PATTERNS.registryKeys) || [];
  iocs.registryKeys = [...new Set(regMatches)].slice(0, 20);

  // Extract base64 blobs (limit to prevent memory issues)
  const b64Matches = code.match(IOC_PATTERNS.base64Blobs) || [];
  iocs.base64Blobs = [...new Set(b64Matches.slice(0, 10))];

  // Extract hex strings
  const hexMatches = code.match(IOC_PATTERNS.hexStrings) || [];
  iocs.hexStrings = [...new Set(hexMatches.slice(0, 10))];

  return iocs;
}

export function categorizeFindings(matches) {
  const categories = {};
  
  for (const match of matches) {
    const cat = match.category || "unknown";
    if (!categories[cat]) {
      categories[cat] = {
        ...CATEGORY_INFO[cat],
        findings: [],
        count: 0,
      };
    }
    categories[cat].findings.push(match);
    categories[cat].count += 1;
  }
  
  return categories;
}

export function formatFileSize(bytes) {
  if (bytes === 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + " " + sizes[i];
}

export function escapeHtml(text) {
  const div = document.createElement("div");
  div.textContent = text;
  return div.innerHTML;
}

export function debounce(fn, delay) {
  let timeout;
  return (...args) => {
    clearTimeout(timeout);
    timeout = setTimeout(() => fn(...args), delay);
  };
}
