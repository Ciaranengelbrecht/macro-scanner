# MacroChecker Web App

A **100% client-side static web application** for analyzing macro-enabled Office documents directly in your browser.

## 🚀 Quick Start

**No installation required!** Just open the HTML file:

```bash
open dist/index.html
```

Or visit the live version if deployed to a web host.

## ✨ Features

- ✅ **Zero dependencies** — No Python, Node.js, or server required to run
- ✅ **Complete privacy** — All analysis happens in your browser; no files leave your device
- ✅ **Cross-platform** — Works on any OS with a modern browser (Chrome, Firefox, Safari, Edge)
- ✅ **Drag & drop** — Simply drop a `.docm`, `.xlsm`, `.pptm`, or similar file
- ✅ **Same detection logic** — Identical scoring rules as the Python/PowerShell versions
- ✅ **Rich UI** — Live progress, risk scores, auto-run triggers, suspicious indicators, heuristics, and logs

## 📦 What's Analyzed

The web app extracts VBA macros from:
- Word documents (`.docm`, `.dotm`)
- Excel workbooks (`.xlsm`, `.xlsb`, `.xltm`, `.xlam`)
- PowerPoint presentations (`.pptm`, `.ppsm`, `.ppam`, `.potm`)

And detects:
- **Auto-run triggers** (AutoOpen, Document_Open, Workbook_Open, etc.)
- **Suspicious APIs** (Shell, WScript.Shell, CreateObject, PowerShell, URLDownloadToFile, etc.)
- **Obfuscation patterns** (Chr, StrReverse, Base64 blobs, encoded commands)
- **Heuristics** (line count, entropy, binary bytes, trigger combinations)

## 🛠️ Development

### Prerequisites

- Node.js 16+ (for building only; not required to run the app)

### Build from source

```bash
# Install dependencies
npm install

# Build the static bundle
npm run build
```

The output goes to `dist/` and includes:
- `index.html` — Main HTML file
- `styles.css` — Stylesheet
- `assets/app.js` — Bundled JavaScript (includes JSZip for parsing Office files)

### Project Structure

```
webapp/
├── src/
│   ├── index.html          # Main HTML template
│   ├── styles.css          # Styling
│   ├── main.js             # UI logic and event handlers
│   └── lib/
│       ├── analyzer.js     # Main analysis orchestrator
│       ├── vba.js          # VBA extraction (ZIP + CFB parsing)
│       ├── cfb.js          # Compound File Binary parser
│       ├── rules.js        # Detection rules and scoring
│       └── utils.js        # Utilities (entropy, risk levels, etc.)
├── scripts/
│   └── build.js            # Build script (esbuild)
├── dist/                   # Built static files (ready to deploy)
└── package.json
```

## 🌐 Deployment

### Local Testing

```bash
# Option 1: Open directly
open dist/index.html

# Option 2: Simple HTTP server
cd dist
python3 -m http.server 8080
# Visit http://localhost:8080
```

### Static Hosting

Deploy the `dist/` folder to any static host:

**GitHub Pages:**
```bash
# Push dist/ to gh-pages branch
git subtree push --prefix webapp/dist origin gh-pages
```

**Netlify/Vercel:**
- Drag and drop the `dist/` folder to their web UI
- Or connect your repo and set build directory to `webapp/dist`

**AWS S3 / Azure Static Web Apps / Cloudflare Pages:**
- Upload the `dist/` folder contents
- Enable static website hosting

No server-side code needed — it's pure HTML/CSS/JS!

## 🔒 Privacy & Security

- **All processing is local** — Files are read and analyzed entirely in your browser using the File API
- **No data is transmitted** — Nothing is uploaded to any server
- **No tracking** — No analytics, cookies, or external requests
- **Open source** — All code is visible and auditable

## 🧪 How It Works

1. **File Upload**: User selects/drops a macro-enabled Office file
2. **Container Detection**: Identifies ZIP (OpenXML) or CFB (legacy binary) format
3. **VBA Extraction**: 
   - For `.docm`/`.xlsm`/`.pptm`: Unzips and extracts `vbaProject.bin`
   - For `.xls`/`.doc`: Parses compound file binary structure directly
   - Decompresses VBA streams using RLE + LZ77 algorithm
4. **Pattern Matching**: Scans extracted VBA code against detection rules
5. **Scoring**: Aggregates weights from matched triggers and indicators
6. **Risk Classification**: Maps score to risk level (Minimal/Low/Medium/High/Critical)
7. **UI Update**: Displays results with detailed breakdown

## 📝 License

Same license as the parent MacroChecker project.

## 🤝 Contributing

Found a bug or want to add a detection rule? Please open an issue or PR in the main repository!
