const path = require("path");
const fs = require("fs/promises");
const esbuild = require("esbuild");

async function ensureDir(dirPath) {
  await fs.mkdir(dirPath, { recursive: true });
}

async function main() {
  const root = path.resolve(__dirname, "..");
  const srcDir = path.join(root, "src");
  const distDir = path.join(root, "dist");

  await fs.rm(distDir, { recursive: true, force: true });
  await ensureDir(distDir);

  // Bundle JavaScript
  const jsResult = await esbuild.build({
    entryPoints: [path.join(srcDir, "main.js")],
    bundle: true,
    write: false,
    format: "iife",
    target: ["es2020"],
    platform: "browser",
    sourcemap: false,
    minify: false,
    legalComments: "none",
  });

  const bundledJs = jsResult.outputFiles[0].text;
  console.log(`  Bundled JS: ${(bundledJs.length / 1024).toFixed(1)}kb`);

  // Read CSS
  const css = await fs.readFile(path.join(srcDir, "styles.css"), "utf-8");
  console.log(`  CSS: ${(css.length / 1024).toFixed(1)}kb`);

  // Read HTML template
  let html = await fs.readFile(path.join(srcDir, "index.html"), "utf-8");

  // Replace stylesheet link with inline styles
  html = html.replace(
    /<link rel="stylesheet" href="\.\/styles\.css"\s*\/?>/,
    `<style>\n${css}\n</style>`
  );

  // Replace script tag with inline script
  html = html.replace(
    /<script src="\.\/assets\/app\.js"><\/script>/,
    `<script>\n${bundledJs}\n</script>`
  );

  // Write the single-file HTML
  const outputPath = path.join(distDir, "MacroChecker.html");
  await fs.writeFile(outputPath, html);

  // Create README
  const readme = `MacroChecker Web - Standalone Distribution
==========================================

USAGE:
1. Open MacroChecker.html in any modern web browser (Chrome, Firefox, Edge, Safari)
2. Drag and drop macro-enabled files onto the upload area, or click "Choose Files"
3. Review the analysis results

SUPPORTED FILE TYPES:
- Modern Office: .xlsm, .xlsb, .xltm, .xlam, .docm, .dotm, .pptm, .ppsm, .ppam, .potm
- Legacy Office: .xls, .doc, .ppt

FEATURES:
- Batch analysis of multiple files
- Risk scoring with Critical/High/Medium/Low/Minimal levels
- Auto-run trigger detection (AutoOpen, Workbook_Open, etc.)
- Suspicious indicator detection (Shell, PowerShell, Downloads, etc.)
- IOC extraction (URLs, IPs, domains, file paths, registry keys)
- MITRE ATT&CK technique mapping
- Code entropy analysis
- Export results to JSON or HTML report
- Dark/Light theme toggle

PRIVACY:
All analysis is performed locally in your browser.
No data is sent to any server.

REQUIREMENTS:
- Modern web browser with JavaScript enabled
- Works offline - no internet connection required
`;

  await fs.writeFile(path.join(distDir, "README.txt"), readme);

  const finalSize = Buffer.byteLength(html, "utf-8");
  console.log(`\n  ✓ Output: MacroChecker.html (${(finalSize / 1024).toFixed(1)}kb)`);
  console.log(`  ✓ README.txt included`);
  console.log(`\nBuild completed! Open dist/MacroChecker.html in any browser.`);
  console.log(`The dist folder can be zipped and distributed as-is.`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
