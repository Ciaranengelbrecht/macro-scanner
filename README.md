# Macro Checker

Cross-platform tooling for triaging macro-enabled Microsoft Office documents:

- `macrochecker.ps1` — Windows-focused, PowerShell-based analyzer with a WPF GUI backed by COM automation and Microsoft Defender integration.
- `macrochecker_mac.py` — macOS-friendly Python analyzer that uses `oletools` for VBA extraction plus a Tkinter GUI (drag & drop via `tkinterdnd2`).
- **`webapp/`** — **Pure JavaScript static web app** that runs entirely in the browser with zero dependencies or server requirements.

## ✨ Features

- Drag-and-drop WPF interface with browse support, live progress, and rich result cards.
- Background worker to keep the UI responsive while scanning.
- Reusable analysis engine that can also be invoked headlessly from the console.
- Defender integration (optional) plus COM-based static extraction for Word, Excel, and PowerPoint.
- Extended heuristic scoring with auto-run trigger detection, suspicious API usage, obfuscation markers, and risk classification.
- Web app batch triage: drop dozens of files at once, get a color-coded summary, and flip through each sample with navigation controls.
- Enhanced client-side heuristics catching WMI abuse, Excel 4 bridges, automation security downgrades, dense obfuscation, and embedded binary/hex payloads.
- Detailed activity logs and error reporting to help analysts understand what succeeded or failed.

## ✅ Requirements

### Windows / PowerShell version

- Windows 10/11 with PowerShell 5.1+ (or PowerShell 7)
- Microsoft Office installed locally with "Trust access to the VBA project object model" enabled
- Microsoft Defender cmdlets (`Start-MpScan`, `Get-MpThreatDetection`) for optional on-demand AV scanning
- Execution policy that allows running local scripts (`RemoteSigned`, `Bypass`, etc.)

### macOS / Python version

- macOS with Python 3.10+ (a virtual environment is recommended)
- `pip install -r requirements.txt` (installs `oletools`; optionally install `tkinterdnd2` for drag & drop)
- Optional: Microsoft Defender for Endpoint CLI (`mdatp`) for on-host scanning — the script auto-detects and runs a quick scan when present

## 🚀 Usage (Windows / PowerShell)

### GUI mode (recommended for analysts)

```powershell
powershell -ExecutionPolicy Bypass -File .\macrochecker.ps1 -Gui
```

Or simply run the script without parameters; it will auto-launch the GUI if no path is provided.

**Workflow**

1. Drag & drop a `.docm`, `.xlsm`, `.pptm`, or similar macro-enabled file into the drop zone (or click **Browse**).
2. Hit **Run scan**. The progress bar and status line show Defender, extraction, and heuristic stages.
3. Review the risk card, auto-run triggers, suspicious indicators, and log output once complete.

### Console mode (automation / pipelines)

```powershell
powershell -ExecutionPolicy Bypass -File .\macrochecker.ps1 -Path "C:\Samples\invoice.docm"
```

The console view mirrors the GUI data: Defender findings, macro count, risk level and score, trigger/indicator lists, plus a detailed activity log.

## 🍎 Usage (macOS Python)

### Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
# Optional for drag & drop in the GUI
pip install tkinterdnd2
```

### GUI mode (default)

```bash
python macrochecker_mac.py
```

- Drag & drop (if `tkinterdnd2` is installed) or click **Browse** to pick a `.docm`, `.xlsm`, `.pptm`, etc.
- The progress bar highlights VBA extraction, heuristic analysis, and the optional `mdatp` scan.
- Risk level, score, auto-run triggers, suspicious indicators, and the activity log update live.

### CLI mode / automation

```bash
python macrochecker_mac.py --path /path/to/sample.docm
# Emit JSON for downstream tooling
python macrochecker_mac.py --path sample.xlsm --json
```

The CLI prints identical insights: macro count, heuristics, triggers, suspicious indicators, and status of the optional Defender (mdatp) scan.

## 🌐 Usage (Web App - Static / No Installation)

**The web app requires NO Python, NO server, NO installation** — just open the HTML file in any modern browser!

### Quick Start

1. Open `webapp/dist/index.html` in your browser (Chrome, Firefox, Safari, Edge)
2. Drag & drop one or more macro-enabled Office files (`.docm`, `.xlsm`, `.pptm`, etc.) or click **Choose file** (multi-select is supported)
3. Analysis runs entirely in-browser using JavaScript
4. Review the batch summary (color-coded by risk) and use the navigation arrows or summary cards to drill into each document’s details—risk score, triggers, indicators, heuristics, code preview, and logs

### Features

✅ **100% client-side** — All processing happens in your browser; no files are uploaded to any server  
✅ **Cross-platform** — Works on Windows, macOS, Linux, or any OS with a modern browser  
✅ **Batch uploads** — Drop 10, 20, or 30 documents at once, get an at-a-glance summary, and step through each sample’s findings  
✅ **No permissions** — No need for Python, Office installation, or admin rights  
✅ **Portable** — Upload to any web host (GitHub Pages, S3, Netlify, etc.) or run locally  
✅ **Same scoring logic** — Uses identical detection rules and heuristics as the Python/PowerShell versions

### Building from Source

If you want to modify the web app or rebuild it:

```bash
cd webapp
npm install
npm run build
```

The bundled static files will be output to `webapp/dist/`. You can then open `dist/index.html` directly or deploy the entire `dist/` folder to any static web host.

### Deployment Options

**Local use:**
```bash
# Just open the file
open webapp/dist/index.html

# Or serve with Python's built-in server
cd webapp/dist
python3 -m http.server 8080
# Visit http://localhost:8080
```

**Static hosting:**
- Upload the `webapp/dist/` folder contents to GitHub Pages, Netlify, Vercel, AWS S3, Azure Static Web Apps, or any static hosting service
- No server-side code required — it's just HTML, CSS, and JavaScript



You can ship the Python analyzer as a self-contained app bundle/executable via PyInstaller.

### 1. Install packaging dependencies

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-packaging.txt
```

> On Windows, run the commands inside a PowerShell prompt and replace `source .venv/bin/activate` with `.\.venv\Scripts\Activate.ps1`.

### 2. Run the builder (macOS or Windows)

```bash
python packaging/build.py
```

The script wraps PyInstaller with the right options (windowed mode, required hidden imports, `tkinterdnd2` assets, etc.) and drops artifacts under `dist/`:

- **macOS:** `dist/MacroChecker.app` — double-clickable bundle. Notarize/sign it before distributing to bypass Gatekeeper.
- **Windows:** `dist/MacroChecker/MacroChecker.exe` — copy the whole folder (it contains dependent DLLs). Sign the EXE for smoother SmartScreen handling.

Cross-compiling is not supported; run the build on each target OS. For enterprise deployment, follow the platform’s signing/notarization guidance (Developer ID for macOS, Authenticode for Windows) so end-users can launch the app without extra prompts.

## �🔍 Heuristic coverage

- Auto-run entry points for Word (AutoOpen, Document_Open, etc.), Excel (Workbook_Open, Auto_Open, Worksheet events), and PowerPoint (Presentation_Open / SlideShow begin).
- Suspicious APIs such as `WScript.Shell`, `CreateObject`, `PowerShell` invocation, `URLDownloadToFile`, `MSXML2.XMLHTTP`, `ADODB.Stream`, `WinHttpRequest`, registry modification calls, encoded PowerShell cradles, and typical obfuscation helpers (`Chr`, `StrReverse`, long Base64 blocks).
- Additional scoring boosts when Defender flags the file or when multiple categories of indicators stack together (auto-run + download cradle, etc.).
- Aggregated heuristics like line counts, entropy, and binary byte detection to provide extra signal in the log.

## ⚠️ Limitations & tips

- COM automation requires Office to be installed and "Trust access to the VBA project object model" enabled; otherwise extraction will fail (the log will make this clear).
- Running the GUI requires STA mode; the script automatically relaunches itself if needed.
- Defender scans add a few seconds and require elevated permissions on some endpoints—skip GUI mode and call `Invoke-MacroAnalysis` directly if this is a bottleneck.
- The tool performs static analysis only. Treat the output as triage guidance, not a sign-off verdict.

## 🔧 Extending

### PowerShell

The heavy lifting lives in `Invoke-MacroAnalysis`. Dot-source the script and call the function directly in automation:

```powershell
. .\macrochecker.ps1
Invoke-MacroAnalysis -Path "C:\Samples\invoice.docm"
```

You’ll receive a `PSCustomObject` containing `RiskLevel`, `RiskScore`, `AutoRunTriggers`, `SuspiciousPatterns`, `DefenderFindings`, `MacroModuleCount`, `Heuristics`, `Log`, and `Errors`.

### Python

Import `macrochecker_mac.py` into your own tooling and call `analyze_file(Path(...))`. The function returns an `AnalysisResult` dataclass that mirrors the PowerShell object and can be serialized via `.to_dict()` / `.json`.
