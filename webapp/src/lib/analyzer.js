import { AUTO_TRIGGER_RULES, INDICATOR_RULES, FILE_TYPE_MAP, IOC_PATTERNS, MITRE_MAPPING, CATEGORY_INFO, LEGITIMATE_PATTERNS, BENIGN_TRIGGER_CONTEXTS, MALICIOUS_COMBOS } from "./rules.js";
import { applyRules, computeEntropy, determineRisk, extensionOf, timestamp, extractIOCs, categorizeFindings } from "./utils.js";
import { extractVbaFromBuffer } from "./vba.js";

// Maximum file size (50 MB) to prevent memory issues
const MAX_FILE_SIZE = 50 * 1024 * 1024;

export async function analyzeFile(file, progressCb = () => {}) {
  const log = [timestamp(`Loaded ${file.name}`)];
  const errors = [];
  const update = (pct, message) => {
    progressCb(pct, message);
    if (message) {
      log.push(timestamp(message));
    }
  };

  // File size validation
  if (file.size > MAX_FILE_SIZE) {
    const sizeMB = (file.size / (1024 * 1024)).toFixed(1);
    errors.push(`File too large (${sizeMB} MB). Maximum supported size is 50 MB.`);
    log.push(timestamp(`Rejected: file size ${sizeMB} MB exceeds limit`));
    return buildResult({
      file,
      docType: FILE_TYPE_MAP[extensionOf(file.name)] || "Unknown",
      log,
      errors,
      macroModules: 0,
    });
  }

  update(5, "Preparing file buffer");
  const arrayBuffer = await file.arrayBuffer();
  const ext = extensionOf(file.name);
  const docType = FILE_TYPE_MAP[ext] || "Unknown";

  // Validate file extension
  if (!FILE_TYPE_MAP[ext]) {
    log.push(timestamp(`Warning: Unrecognized extension "${ext}"`));
  }

  update(25, "Extracting macros");
  let extracted = { modules: [], rawCode: "" };
  try {
    extracted = await extractVbaFromBuffer(arrayBuffer, log);
  } catch (error) {
    const message = error?.message || String(error);
    errors.push(message);
    log.push(timestamp(`Extraction failed: ${message}`));
    return buildResult({
      file,
      docType,
      log,
      errors,
      macroModules: 0,
    });
  }

  const macroModules = extracted.modules.length;
  if (macroModules === 0) {
    update(100, "No macros detected");
    return buildResult({ file, docType, log, errors, macroModules });
  }

  update(60, "Running heuristics");
  const code = extracted.rawCode.replace(/\r/g, "\n");
  const lines = code.split(/\n/).filter((line) => line.trim().length);
  const totalLength = lines.reduce((sum, line) => sum + line.length, 0);
  const averageLineLength = lines.length ? Number((totalLength / lines.length).toFixed(2)) : 0;
  const entropy = computeEntropy(code);

  const autoResult = applyRules(code, AUTO_TRIGGER_RULES);
  const indicatorResult = applyRules(code, INDICATOR_RULES);

  // Extract IOCs
  update(70, "Extracting indicators of compromise");
  const iocs = extractIOCs(code);

  // Categorize findings
  const categorizedFindings = categorizeFindings(indicatorResult.matches || []);

  const heuristics = {
    LineCount: lines.length,
    AverageLineLength: averageLineLength,
    Entropy: entropy,
    LongBase64Detected: /[A-Za-z0-9+/]{200,}={0,2}/.test(code),
    BinaryBytesDetected: /[\x00-\x08\x0B\x0C\x0E-\x1F]/.test(code),
    AutoTriggerCount: autoResult.hits.length,
    SuspiciousHitCount: indicatorResult.hits.length,
    HexBlobCount: 0,
    ChrCallCount: 0,
    ChrConcatChains: 0,
    Excel4Indicators: 0,
    DerivedIndicatorHits: 0,
    AutomationSecurityLowered: false,
    EventsDisabled: false,
    IOCsFound: Object.values(iocs).reduce((sum, arr) => sum + arr.length, 0),
  };

  enrichHeuristics(code, heuristics, indicatorResult);

  // ===== ANALYZE LEGITIMATE PATTERNS =====
  update(75, "Analyzing code patterns");
  const legitimateResult = analyzeLegitimatePatterns(code);
  
  // ===== CHECK FOR MALICIOUS COMBINATIONS =====
  const maliciousCombos = checkMaliciousCombos(code);
  
  // ===== CALCULATE RISK SCORE =====
  let score = autoResult.score + indicatorResult.score;
  
  // Add malicious combo bonus
  score += maliciousCombos.bonusScore;
  
  // Enhanced scoring logic
  if (autoResult.hits.length && indicatorResult.hits.length) {
    score += 10;
  }
  if (indicatorResult.hits.length >= 8) {
    score += 10;
  }

  // IOC-based scoring
  if (iocs.urls.length > 0) {
    score += Math.min(15, iocs.urls.length * 3);
  }
  if (iocs.ipv4.length > 0) {
    score += Math.min(10, iocs.ipv4.length * 4);
  }
  if (iocs.registryKeys.length > 0) {
    score += Math.min(12, iocs.registryKeys.length * 4);
  }

  const signalBuckets = [
    autoResult.hits.length > 0,
    indicatorResult.hits.length >= 3,
    heuristics.HexBlobCount > 0 || heuristics.LongBase64Detected,
    heuristics.ChrCallCount >= 30,
    entropy >= 4.5,
    iocs.urls.length > 0 || iocs.ipv4.length > 0,
  ].filter(Boolean).length;

  if (signalBuckets >= 5) {
    score += 20;
  } else if (signalBuckets >= 4) {
    score += 15;
  } else if (signalBuckets === 3) {
    score += 8;
  } else if (signalBuckets === 2) {
    score += 4;
  }

  // Critical indicator boost
  const criticalHits = indicatorResult.matches?.filter(m => m.severity === "critical") || [];
  if (criticalHits.length >= 2) {
    score += 15;
  } else if (criticalHits.length === 1) {
    score += 8;
  }

  // ===== LEGITIMATE PATTERN MITIGATION =====
  // Reduce score if file has strong legitimate patterns and weak suspicious patterns
  if (legitimateResult.score >= 40 && score < 40) {
    // Strong legitimate presence with low suspicious - reduce score
    score = Math.max(0, score - Math.floor(legitimateResult.score / 4));
  }
  
  // Check for benign auto-trigger contexts
  const benignContexts = checkBenignTriggerContexts(code);
  if (benignContexts.benignContexts > 0 && autoResult.hits.length > 0) {
    // Auto-trigger appears in benign context - reduce its weight
    score = Math.max(0, score - (benignContexts.benignContexts * 5));
  }

  heuristics.SuspiciousHitCount = indicatorResult.hits.length;
  heuristics.CriticalIndicators = criticalHits.length;
  heuristics.LegitimatePatterns = legitimateResult.matches.length;
  heuristics.LegitimateScore = legitimateResult.score;
  heuristics.MaliciousCombos = maliciousCombos.triggered.length;

  const riskLevel = determineRisk(score);
  
  // ===== CALCULATE CONFIDENCE AND VERDICT =====
  update(90, "Determining verdict");
  const analysisContext = {
    autoResult,
    indicatorResult,
    heuristics,
    iocs,
    legitimateResult,
    maliciousCombos,
    macroModules,
    code,
    riskScore: score,
  };
  
  const confidence = calculateConfidence(analysisContext);
  const verdictResult = determineVerdict(analysisContext);

  update(100, "Analysis complete");

  return buildResult({
    file,
    docType,
    log,
    errors,
    macroModules,
    autoTriggers: autoResult.hits,
    suspiciousHits: indicatorResult.hits,
    riskScore: score,
    riskLevel,
    heuristics,
    rawCode: code,
    iocs,
    categories: categorizedFindings,
    confidence: confidence.level,
    confidenceDetails: confidence,
    verdict: verdictResult,
    legitimatePatterns: legitimateResult.matches,
    maliciousCombos: maliciousCombos.triggered,
    mitreTechniques: getMitreTechniques(indicatorResult.hits),
  });
}

function buildResult({
  file,
  docType,
  log,
  errors,
  macroModules,
  autoTriggers = [],
  suspiciousHits = [],
  riskScore = 0,
  riskLevel = "Minimal",
  heuristics = {},
  rawCode = "",
  iocs = {},
  categories = {},
  confidence = "low",
  confidenceDetails = null,
  verdict = null,
  legitimatePatterns = [],
  maliciousCombos = [],
  mitreTechniques = [],
}) {
  // Default verdict for files with no macros or errors
  const defaultVerdict = {
    verdict: macroModules === 0 ? "Clean" : "Unknown",
    reason: macroModules === 0 ? "No macros present" : "Analysis incomplete",
    color: macroModules === 0 ? "#4ade80" : "#9aa5c2",
    icon: macroModules === 0 ? "✓" : "❓",
  };
  
  return {
    path: file.name,
    docType,
    macroModules,
    riskScore,
    riskLevel,
    autoTriggers,
    suspiciousHits,
    heuristics,
    errors,
    log,
    avFindings: null,
    rawCode,
    iocs,
    categories,
    confidence,
    confidenceDetails: confidenceDetails || { level: confidence, score: 0, factors: [] },
    verdict: verdict || defaultVerdict,
    legitimatePatterns,
    maliciousCombos,
    mitreTechniques,
    analyzedAt: new Date().toISOString(),
  };
}

function enrichHeuristics(code, heuristics, indicatorResult) {
  let derivedHits = 0;
  const addDerivedHit = (label, weight, severity = "medium", category = "obfuscation") => {
    if (!indicatorResult.hits.includes(label)) {
      indicatorResult.hits.push(label);
      indicatorResult.matches = indicatorResult.matches || [];
      indicatorResult.matches.push({ label, weight, severity, category });
    }
    indicatorResult.score += weight;
    derivedHits += 1;
  };

  if (heuristics.LongBase64Detected) {
    addDerivedHit("Large Base64 payload", 10, "high", "obfuscation");
  }

  if (heuristics.BinaryBytesDetected) {
    addDerivedHit("Binary payload bytes embedded", 6, "medium", "obfuscation");
  }

  const hexMatches = code.match(/\b[0-9A-F]{160,}\b/gi) || [];
  heuristics.HexBlobCount = hexMatches.length;
  if (hexMatches.length) {
    addDerivedHit("Large hex blob", Math.min(20, 8 + hexMatches.length * 2), "high", "obfuscation");
  }

  const chrMatches = code.match(/Chr\s*\(/gi) || [];
  heuristics.ChrCallCount = chrMatches.length;
  if (chrMatches.length >= 30) {
    addDerivedHit("High-density Chr obfuscation", 8, "medium", "obfuscation");
  }

  const concatMatches = code.match(/(&|\+)\s*Chr\s*\(/gi) || [];
  heuristics.ChrConcatChains = concatMatches.length;
  if (concatMatches.length >= 15) {
    addDerivedHit("String concatenation payload building", 6, "medium", "obfuscation");
  }

  const excel4Matches = code.match(/(REGISTER\.ID|GET\.WORKSPACE|CALL\(|WORKBOOK\.NAME|EXECUTEEXCEL4MACRO)/gi) || [];
  heuristics.Excel4Indicators = excel4Matches.length;
  if (excel4Matches.length && !indicatorResult.hits.includes("Excel 4.0 macro indicators")) {
    addDerivedHit("Excel 4.0 macro indicators", 14, "critical", "execution");
  }

  if (/AutomationSecurity\s*=\s*msoAutomationSecurityLow/i.test(code)) {
    heuristics.AutomationSecurityLowered = true;
  }
  if (/Application\.EnableEvents\s*=\s*False/i.test(code)) {
    heuristics.EventsDisabled = true;
  }

  // Additional derived indicators
  const suspiciousVarNames = code.match(/\b(payload|shellcode|inject|exploit|bypass|obfusc|encoded|decrypt)\w*/gi) || [];
  if (suspiciousVarNames.length >= 3) {
    addDerivedHit("Suspicious variable naming", 6, "medium", "obfuscation");
  }

  // Check for very long lines (often obfuscation)
  const longLines = code.split('\n').filter(line => line.length > 500).length;
  if (longLines >= 3) {
    addDerivedHit("Multiple long lines (possible obfuscation)", 4, "low", "obfuscation");
  }

  heuristics.DerivedIndicatorHits = derivedHits;
}

// ============================================================================
// COMPREHENSIVE CONFIDENCE & VERDICT SYSTEM
// ============================================================================

/**
 * Analyze legitimate patterns in the code
 * Returns score and matched patterns indicating normal VBA usage
 */
function analyzeLegitimatePatterns(code) {
  const matches = [];
  let score = 0;
  const categoryCounts = {};
  
  for (const rule of LEGITIMATE_PATTERNS) {
    if (rule.pattern.test(code)) {
      matches.push({
        label: rule.label,
        weight: rule.weight,
        category: rule.category,
      });
      score += rule.weight;
      categoryCounts[rule.category] = (categoryCounts[rule.category] || 0) + 1;
    }
  }
  
  return { matches, score, categoryCounts };
}

/**
 * Check for malicious pattern combinations
 * These are pattern pairs/triples that strongly indicate malicious intent
 */
function checkMaliciousCombos(code) {
  const triggered = [];
  let bonusScore = 0;
  
  for (const combo of MALICIOUS_COMBOS) {
    const allMatch = combo.patterns.every(p => p.test(code));
    if (allMatch) {
      triggered.push({
        label: combo.label,
        weight: combo.weight,
      });
      bonusScore += combo.weight;
    }
  }
  
  return { triggered, bonusScore };
}

/**
 * Check if auto-triggers appear in benign contexts
 */
function checkBenignTriggerContexts(code) {
  let benignContexts = 0;
  const matched = [];
  
  for (const context of BENIGN_TRIGGER_CONTEXTS) {
    if (context.pattern.test(code)) {
      benignContexts += 1;
      matched.push(context.label);
    }
  }
  
  return { benignContexts, matched };
}

/**
 * Calculate analysis confidence - how certain we are about the verdict
 * This considers BOTH suspicious and legitimate patterns
 */
function calculateConfidence(analysisContext) {
  const {
    autoResult,
    indicatorResult,
    heuristics,
    iocs,
    legitimateResult,
    maliciousCombos,
    macroModules,
    code,
  } = analysisContext;
  
  // Start with base confidence from having macros to analyze
  let confidencePoints = macroModules > 0 ? 20 : 0;
  const factors = [];
  
  // ===== SIGNALS THAT INCREASE CONFIDENCE (we're sure about the assessment) =====
  
  // High confidence in CLEAN verdict when:
  if (legitimateResult.score >= 30 && indicatorResult.score < 15) {
    confidencePoints += 35;
    factors.push("Strong legitimate patterns, minimal suspicious");
  }
  
  if (legitimateResult.matches.length >= 10) {
    confidencePoints += 15;
    factors.push("Many legitimate patterns detected");
  }
  
  // Multiple legitimate categories used (diverse functionality)
  const legitCategories = Object.keys(legitimateResult.categoryCounts).length;
  if (legitCategories >= 4) {
    confidencePoints += 15;
    factors.push("Diverse legitimate functionality");
  } else if (legitCategories >= 2) {
    confidencePoints += 8;
  }
  
  // User interaction patterns (MsgBox, InputBox, UserForm) - strong benign signal
  const hasUserInteraction = /\b(MsgBox|InputBox|UserForm)\b/i.test(code);
  if (hasUserInteraction && indicatorResult.score < 30) {
    confidencePoints += 12;
    factors.push("User interaction present");
  }
  
  // Error handling present - sign of professional code
  const hasErrorHandling = /On\s+Error\s+(Resume|GoTo)/i.test(code);
  if (hasErrorHandling) {
    confidencePoints += 5;
  }
  
  // Option Explicit - sign of professional code
  if (/Option\s+Explicit/i.test(code)) {
    confidencePoints += 5;
    factors.push("Professional code structure");
  }
  
  // High confidence in SUSPICIOUS/MALICIOUS verdict when:
  if (maliciousCombos.triggered.length >= 2) {
    confidencePoints += 40;
    factors.push("Multiple malicious pattern combinations");
  } else if (maliciousCombos.triggered.length === 1) {
    confidencePoints += 25;
    factors.push("Malicious pattern combination detected");
  }
  
  const criticalCount = indicatorResult.matches?.filter(m => m.severity === "critical").length || 0;
  if (criticalCount >= 2) {
    confidencePoints += 30;
    factors.push("Multiple critical indicators");
  } else if (criticalCount === 1) {
    confidencePoints += 15;
    factors.push("Critical indicator present");
  }
  
  if (heuristics.LongBase64Detected && heuristics.HexBlobCount > 0) {
    confidencePoints += 20;
    factors.push("Multiple obfuscation types");
  }
  
  if (iocs.urls.length >= 2 || iocs.ipv4.length >= 1) {
    confidencePoints += 15;
    factors.push("Network IOCs detected");
  }
  
  // High entropy with execution patterns
  if (heuristics.Entropy >= 4.5 && indicatorResult.score >= 20) {
    confidencePoints += 15;
    factors.push("High entropy with suspicious patterns");
  }
  
  // Shell + Download combo
  if (/Shell\s*\(/i.test(code) && /(URLDownload|MSXML2|WinHttp)/i.test(code)) {
    confidencePoints += 20;
    factors.push("Download and execute pattern");
  }
  
  // ===== SIGNALS THAT DECREASE CONFIDENCE (uncertain assessment) =====
  
  // Mixed signals - both legitimate and suspicious
  if (legitimateResult.score >= 20 && indicatorResult.score >= 20) {
    confidencePoints -= 15;
    factors.push("Mixed legitimate and suspicious patterns");
  }
  
  // Only low-severity indicators
  const onlyLowSeverity = indicatorResult.matches?.every(m => m.severity === "low");
  if (onlyLowSeverity && indicatorResult.hits.length > 0) {
    confidencePoints -= 10;
    factors.push("Only low-severity indicators");
  }
  
  // Very short code - limited analysis possible
  if (heuristics.LineCount < 10) {
    confidencePoints -= 10;
    factors.push("Very short code - limited analysis");
  }
  
  // Calculate final confidence level
  let level;
  if (confidencePoints >= 70) {
    level = "high";
  } else if (confidencePoints >= 45) {
    level = "medium";
  } else {
    level = "low";
  }
  
  return {
    level,
    score: Math.max(0, Math.min(100, confidencePoints)),
    factors,
  };
}

/**
 * Determine the final verdict based on all analysis
 */
function determineVerdict(analysisContext) {
  const {
    indicatorResult,
    legitimateResult,
    maliciousCombos,
    heuristics,
    iocs,
    riskScore,
    autoResult,
    code,
  } = analysisContext;
  
  const criticalCount = indicatorResult.matches?.filter(m => m.severity === "critical").length || 0;
  const highCount = indicatorResult.matches?.filter(m => m.severity === "high").length || 0;
  
  // Check for benign trigger contexts
  const benignContexts = checkBenignTriggerContexts(code);
  
  // ===== MALICIOUS - High certainty of malicious intent =====
  if (
    maliciousCombos.triggered.length >= 2 ||
    (criticalCount >= 2 && maliciousCombos.triggered.length >= 1) ||
    riskScore >= 100
  ) {
    return {
      verdict: "Malicious",
      reason: "Multiple high-severity attack patterns detected",
      color: "#ff5f6d",
      icon: "🚨",
    };
  }
  
  // ===== SUSPICIOUS - Concerning patterns that need review =====
  if (
    maliciousCombos.triggered.length === 1 ||
    criticalCount >= 1 ||
    (highCount >= 3 && autoResult.hits.length > 0) ||
    (riskScore >= 60 && legitimateResult.score < 30)
  ) {
    return {
      verdict: "Suspicious",
      reason: "Potentially dangerous patterns detected - manual review recommended",
      color: "#ff8c42",
      icon: "⚠️",
    };
  }
  
  // ===== NEEDS REVIEW - Mixed signals =====
  if (
    (indicatorResult.score >= 20 && legitimateResult.score >= 20) ||
    (riskScore >= 30 && riskScore < 60) ||
    (autoResult.hits.length > 0 && benignContexts.benignContexts === 0)
  ) {
    return {
      verdict: "Needs Review",
      reason: "Mixed indicators - recommend manual inspection",
      color: "#ffc857",
      icon: "🔍",
    };
  }
  
  // ===== LIKELY SAFE - Appears legitimate =====
  if (
    legitimateResult.score >= 15 &&
    indicatorResult.score < 20 &&
    criticalCount === 0 &&
    highCount <= 1
  ) {
    return {
      verdict: "Likely Safe",
      reason: "Standard VBA patterns with minimal risk indicators",
      color: "#6cd68d",
      icon: "✅",
    };
  }
  
  // ===== CLEAN - No significant concerns =====
  if (
    indicatorResult.score < 10 &&
    maliciousCombos.triggered.length === 0 &&
    !heuristics.LongBase64Detected
  ) {
    return {
      verdict: "Clean",
      reason: "No malicious indicators detected",
      color: "#4ade80",
      icon: "✓",
    };
  }
  
  // Default fallback
  return {
    verdict: "Unknown",
    reason: "Insufficient data for conclusive assessment",
    color: "#9aa5c2",
    icon: "❓",
  };
}

function getMitreTechniques(hits) {
  const techniques = [];
  const seen = new Set();
  
  for (const hit of hits) {
    if (MITRE_MAPPING[hit] && !seen.has(MITRE_MAPPING[hit].technique)) {
      techniques.push(MITRE_MAPPING[hit]);
      seen.add(MITRE_MAPPING[hit].technique);
    }
  }
  
  return techniques;
}
