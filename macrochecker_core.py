#!/usr/bin/env python3
"""Shared macro analysis logic for CLI, GUI, and web backends."""
from __future__ import annotations

import math
import re
import shutil
import subprocess
from collections import Counter
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, List, Optional

try:
    from oletools.olevba import VBA_Parser
except ImportError as exc:  # pragma: no cover - validated at runtime
    raise SystemExit(
        "oletools is required. Install it with `pip install oletools`."
    ) from exc

ProgressCallback = Optional[Callable[[int, str], None]]

AUTO_TRIGGER_RULES = [
    ("Word: AutoOpen", r"Sub\s+AutoOpen", 15),
    ("Word: Document_Open", r"Document_Open", 12),
    ("Word: Document_Close", r"Document_Close", 8),
    ("Excel: Workbook_Open", r"Workbook_Open", 15),
    ("Excel: Workbook_BeforeClose", r"Workbook_BeforeClose", 10),
    ("Excel: Auto_Open", r"Auto_Open", 8),
    ("Excel: Worksheet_Activate", r"Worksheet_Activate", 6),
    ("PowerPoint: Presentation_Open", r"Presentation_Open", 12),
    ("PowerPoint: SlideShowBegin", r"SlideShowBegin", 6),
]

INDICATOR_RULES = [
    ("Shell execution", r"Shell\s*\(", 15),
    ("WScript.Shell", r"WScript\.Shell", 18),
    ("CreateObject usage", r"CreateObject\s*\(", 10),
    ("PowerShell invocation", r"PowerShell(\.exe)?", 22),
    ("MSXML HTTP client", r"MSXML2\.(XMLHTTP|ServerXMLHTTP)", 15),
    ("ADODB.Stream", r"ADODB\.Stream", 20),
    ("URLDownloadToFile", r"URLDownloadToFile", 18),
    ("WinHTTP request", r"WinHttp\.WinHttpRequest", 14),
    ("Registry modification", r"Reg(CreateKey|Delete|Write|Set)", 12),
    ("Environment variable abuse", r"Environ\s*\(", 10),
    ("Base64 decoding", r"FromBase64String", 14),
    ("Long base64 blob", r"[A-Za-z0-9+/]{120,}={0,2}", 14),
    ("Chr obfuscation", r"Chr\(\s*\d+\s*\)", 10),
    ("String reverse obfuscation", r"StrReverse\s*\(", 10),
    ("Eval/Execute usage", r"\b(Eval|Execute|ExecuteGlobal)\b", 12),
    ("Binary API declarations", r"Declare\s+(PtrSafe\s+)?Function", 12),
    ("File writes", r"Open\s+.+\s+For\s+Output", 8),
    ("Suspicious URL", r"https?://", 6),
    ("Download cradle", r"URLMON\.DLL", 16),
    ("Encoded command", r"-EncodedCommand", 20),
    (
        "Process launch",
        r"CreateObject\s*\(\s*\"WScript\.Shell\"\s*\).+Run",
        16,
    ),
]

RISK_LEVELS = (
    (90, "Critical"),
    (60, "High"),
    (30, "Medium"),
    (1, "Low"),
)

FILE_TYPE_MAP = {
    ".docm": "Word",
    ".dotm": "Word",
    ".xlsm": "Excel",
    ".xlsb": "Excel",
    ".xltm": "Excel",
    ".xlam": "Excel",
    ".xla": "Excel",
    ".pptm": "PowerPoint",
    ".ppsm": "PowerPoint",
    ".ppam": "PowerPoint",
    ".potm": "PowerPoint",
}


def timestamped(message: str) -> str:
    return f"[{datetime.now():%H:%M:%S}] {message}"


@dataclass
class AnalysisResult:
    path: Optional[str]
    doc_type: str = "Unknown"
    macro_modules: int = 0
    risk_score: int = 0
    risk_level: str = "Minimal"
    auto_triggers: List[str] = field(default_factory=list)
    suspicious_hits: List[str] = field(default_factory=list)
    heuristics: Dict[str, object] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    log: List[str] = field(default_factory=list)
    av_findings: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def run_mdatp_scan(path: Path, log_list: List[str]) -> Optional[str]:
    cli = shutil.which("mdatp")
    if not cli:
        log_list.append(timestamped("mdatp CLI not found; skipping AV scan."))
        return None

    cmd = [cli, "scan", "quick", "--path", str(path)]
    log_list.append(timestamped("Running Microsoft Defender (mdatp) quick scan..."))
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
        )
    except Exception as exc:  # pragma: no cover - host dependent
        log_list.append(timestamped(f"Failed to start mdatp scan: {exc}"))
        return None

    if proc.returncode == 0:
        log_list.append(timestamped("mdatp reported no detections."))
        return None

    finding = proc.stdout.strip() or proc.stderr.strip() or "mdatp reported detections."
    log_list.append(timestamped("mdatp reported potential detections."))
    return finding


def detect_file_type(path: Path) -> str:
    return FILE_TYPE_MAP.get(path.suffix.lower(), "Unknown")


def extract_vba(path: Path, log_list: List[str]) -> tuple[int, str]:
    try:
        parser = VBA_Parser(str(path))
    except Exception as exc:  # pragma: no cover - depends on oletools internals
        raise RuntimeError(f"oletools could not parse the file: {exc}") from exc

    modules = 0
    code_chunks: List[str] = []
    try:
        if not parser.detect_vba_macros():
            log_list.append(timestamped("No VBA macros detected in container."))
            return 0, ""

        for (_, _, _, code) in parser.extract_macros():
            if code:
                modules += 1
                code_chunks.append(code)
    finally:
        parser.close()

    log_list.append(timestamped(f"Extracted {modules} macro module(s)."))
    return modules, "\n".join(code_chunks)


def compute_entropy(text: str) -> float:
    if not text:
        return 0.0
    counter = Counter(text)
    length = len(text)
    entropy = -sum((count / length) * math.log2(count / length) for count in counter.values())
    return round(entropy, 2)


def apply_rules(text: str, rules: List[tuple[str, str, int]]) -> tuple[List[str], int]:
    hits: List[str] = []
    total = 0
    for label, pattern, weight in rules:
        if re.search(pattern, text, flags=re.IGNORECASE):
            hits.append(label)
            total += weight
    return hits, total


def determine_risk(score: int) -> str:
    for threshold, label in RISK_LEVELS:
        if score >= threshold:
            return label
    return "Minimal"


def analyze_file(path: Path, progress_cb: ProgressCallback = None, run_av: bool = True) -> AnalysisResult:
    path = Path(path)
    result = AnalysisResult(path=str(path))
    log = result.log

    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")

    log.append(timestamped(f"Analyzing {path}"))
    result.doc_type = detect_file_type(path)
    if progress_cb:
        progress_cb(10, "Identifying file type")

    if run_av:
        result.av_findings = run_mdatp_scan(path, log)
    else:
        log.append(timestamped("AV scan disabled by configuration."))
    if progress_cb:
        progress_cb(25, "Running AV scan")

    try:
        modules, code = extract_vba(path, log)
        result.macro_modules = modules
    except Exception as exc:
        message = f"VBA extraction failed: {exc}"
        log.append(timestamped(message))
        result.errors.append(message)
        if progress_cb:
            progress_cb(100, "Analysis complete with errors")
        return result

    if modules == 0 or not code.strip():
        if progress_cb:
            progress_cb(100, "No macros found")
        return result

    if progress_cb:
        progress_cb(60, "Running heuristics")

    normalized = code.replace("\r", "\n")
    lines = [ln for ln in normalized.split("\n") if ln.strip()]
    avg_length = round(sum(len(ln) for ln in lines) / len(lines), 2) if lines else 0.0
    entropy = compute_entropy(code)

    auto_hits, auto_score = apply_rules(code, AUTO_TRIGGER_RULES)
    suspicious_hits, suspicious_score = apply_rules(code, INDICATOR_RULES)

    score = auto_score + suspicious_score
    if result.av_findings:
        score += 40
    if auto_hits and suspicious_hits:
        score += 10
    if len(suspicious_hits) >= 8:
        score += 10

    result.auto_triggers = auto_hits
    result.suspicious_hits = suspicious_hits
    result.risk_score = score
    result.risk_level = determine_risk(score)
    result.heuristics = {
        "LineCount": len(lines),
        "AverageLineLength": avg_length,
        "Entropy": entropy,
        "LongBase64Detected": bool(re.search(r"[A-Za-z0-9+/]{200,}={0,2}", code)),
        "BinaryBytesDetected": bool(re.search(r"[\x00-\x08\x0B\x0C\x0E-\x1F]", code)),
        "AutoTriggerCount": len(auto_hits),
        "SuspiciousHitCount": len(suspicious_hits),
    }

    log.append(timestamped(f"Heuristic score {score} => {result.risk_level}"))
    if progress_cb:
        progress_cb(100, "Analysis complete")
    return result
