// MITRE ATT&CK Mapping for common VBA malware techniques
export const MITRE_MAPPING = {
  "Shell execution": { tactic: "Execution", technique: "T1059.005", name: "Command and Scripting Interpreter: Visual Basic" },
  "WScript.Shell": { tactic: "Execution", technique: "T1059.005", name: "Command and Scripting Interpreter: Visual Basic" },
  "PowerShell invocation": { tactic: "Execution", technique: "T1059.001", name: "Command and Scripting Interpreter: PowerShell" },
  "MSXML HTTP client": { tactic: "Command and Control", technique: "T1071.001", name: "Application Layer Protocol: Web Protocols" },
  "ADODB.Stream": { tactic: "Command and Control", technique: "T1105", name: "Ingress Tool Transfer" },
  "URLDownloadToFile": { tactic: "Command and Control", technique: "T1105", name: "Ingress Tool Transfer" },
  "Registry modification": { tactic: "Persistence", technique: "T1547.001", name: "Boot or Logon Autostart Execution: Registry Run Keys" },
  "Base64 decoding": { tactic: "Defense Evasion", technique: "T1140", name: "Deobfuscate/Decode Files or Information" },
  "Chr obfuscation": { tactic: "Defense Evasion", technique: "T1027", name: "Obfuscated Files or Information" },
  "Eval/Execute usage": { tactic: "Execution", technique: "T1059.005", name: "Command and Scripting Interpreter: Visual Basic" },
  "Binary API declarations": { tactic: "Execution", technique: "T1106", name: "Native API" },
  "WMI access": { tactic: "Execution", technique: "T1047", name: "Windows Management Instrumentation" },
  "Process launch": { tactic: "Execution", technique: "T1059", name: "Command and Scripting Interpreter" },
  "VirtualProtect/RtlMoveMemory": { tactic: "Defense Evasion", technique: "T1055", name: "Process Injection" },
};

export const AUTO_TRIGGER_RULES = [
  // Word triggers
  { label: "Word: AutoOpen", pattern: /Sub\s+AutoOpen/i, weight: 15, severity: "high" },
  { label: "Word: Document_Open", pattern: /Document_Open/i, weight: 12, severity: "high" },
  { label: "Word: Document_Close", pattern: /Document_Close/i, weight: 8, severity: "medium" },
  { label: "Word: AutoClose", pattern: /AutoClose/i, weight: 10, severity: "medium" },
  { label: "Word: Document_BeforeClose", pattern: /Document_BeforeClose/i, weight: 8, severity: "medium" },
  { label: "Word: AutoExec", pattern: /Sub\s+AutoExec/i, weight: 12, severity: "high" },
  { label: "Word: AutoNew", pattern: /Sub\s+AutoNew/i, weight: 10, severity: "medium" },
  { label: "Word: Document_New", pattern: /Document_New/i, weight: 8, severity: "medium" },
  { label: "Word: Document_ContentControlOnExit", pattern: /Document_ContentControlOnExit/i, weight: 6, severity: "low" },
  
  // Excel triggers
  { label: "Excel: Workbook_Open", pattern: /Workbook_Open/i, weight: 15, severity: "high" },
  { label: "Excel: Workbook_BeforeClose", pattern: /Workbook_BeforeClose/i, weight: 10, severity: "medium" },
  { label: "Excel: Auto_Open", pattern: /Auto_Open/i, weight: 8, severity: "medium" },
  { label: "Excel: Auto_Close", pattern: /Auto_Close/i, weight: 8, severity: "medium" },
  { label: "Excel: Worksheet_Activate", pattern: /Worksheet_Activate/i, weight: 6, severity: "low" },
  { label: "Excel: Worksheet_Change", pattern: /Worksheet_Change/i, weight: 6, severity: "low" },
  { label: "Excel: Worksheet_SelectionChange", pattern: /Worksheet_SelectionChange/i, weight: 4, severity: "low" },
  { label: "Excel: Workbook_SheetActivate", pattern: /Workbook_SheetActivate/i, weight: 6, severity: "low" },
  { label: "Excel: Workbook_Activate", pattern: /Workbook_Activate/i, weight: 6, severity: "low" },
  { label: "Excel: Application.OnTime", pattern: /Application\.OnTime/i, weight: 8, severity: "medium" },
  { label: "Excel: Application.Run", pattern: /Application\.Run/i, weight: 6, severity: "low" },
  { label: "Excel: OnKey shortcuts", pattern: /Application\.OnKey/i, weight: 6, severity: "low" },
  { label: "Excel: Workbook_BeforeSave", pattern: /Workbook_BeforeSave/i, weight: 6, severity: "low" },
  { label: "Excel: Workbook_SheetChange", pattern: /Workbook_SheetChange/i, weight: 4, severity: "low" },
  
  // PowerPoint triggers
  { label: "PowerPoint: Presentation_Open", pattern: /Presentation_Open/i, weight: 12, severity: "high" },
  { label: "PowerPoint: SlideShowBegin", pattern: /SlideShowBegin/i, weight: 6, severity: "medium" },
  { label: "PowerPoint: SlideShowEnd", pattern: /SlideShowEnd/i, weight: 4, severity: "low" },
  { label: "PowerPoint: Presentation_Close", pattern: /Presentation_Close/i, weight: 6, severity: "low" },
  { label: "PowerPoint: Presentation_BeforeSave", pattern: /Presentation_BeforeSave/i, weight: 4, severity: "low" },
  
  // Access triggers
  { label: "Access: AutoExec", pattern: /Macro\s+Name=AutoExec/i, weight: 10, severity: "medium" },
  { label: "Access: Form_Open", pattern: /Form_Open/i, weight: 6, severity: "low" },
  { label: "Access: Form_Load", pattern: /Form_Load/i, weight: 6, severity: "low" },
];

export const INDICATOR_RULES = [
  // Execution - High severity
  { label: "Shell execution", pattern: /Shell\s*\(/i, weight: 15, severity: "high", category: "execution" },
  { label: "WScript.Shell", pattern: /WScript\.Shell/i, weight: 18, severity: "high", category: "execution" },
  { label: "PowerShell invocation", pattern: /PowerShell(\.exe)?/i, weight: 22, severity: "critical", category: "execution" },
  { label: "CMD execution", pattern: /cmd(\.exe)?\s*(\/c|\/k)/i, weight: 18, severity: "high", category: "execution" },
  { label: "MSHTA execution", pattern: /mshta(\.exe)?/i, weight: 20, severity: "critical", category: "execution" },
  { label: "CScript/WScript", pattern: /(cscript|wscript)(\.exe)?/i, weight: 16, severity: "high", category: "execution" },
  { label: "ShellExecute invocation", pattern: /ShellExecute\s*\(/i, weight: 14, severity: "high", category: "execution" },
  { label: "Process launch", pattern: /CreateObject\s*\(\s*["']WScript\.Shell["']\s*\).+Run/i, weight: 16, severity: "high", category: "execution" },
  
  // Object creation - Medium severity
  { label: "CreateObject usage", pattern: /CreateObject\s*\(/i, weight: 10, severity: "medium", category: "execution" },
  { label: "GetObject usage", pattern: /GetObject\s*\(/i, weight: 8, severity: "medium", category: "execution" },
  { label: "Shell.Application automation", pattern: /CreateObject\s*\(\s*["']Shell\.Application/i, weight: 12, severity: "medium", category: "execution" },
  { label: "ScriptControl usage", pattern: /MSScriptControl\.ScriptControl/i, weight: 12, severity: "high", category: "execution" },
  
  // Network - High severity
  { label: "MSXML HTTP client", pattern: /MSXML2\.(XMLHTTP|ServerXMLHTTP)/i, weight: 15, severity: "high", category: "network" },
  { label: "ADODB.Stream", pattern: /ADODB\.Stream/i, weight: 20, severity: "critical", category: "network" },
  { label: "URLDownloadToFile", pattern: /URLDownloadToFile/i, weight: 18, severity: "critical", category: "network" },
  { label: "WinHTTP request", pattern: /WinHttp\.WinHttpRequest/i, weight: 14, severity: "high", category: "network" },
  { label: "Download cradle", pattern: /URLMON\.DLL/i, weight: 16, severity: "critical", category: "network" },
  { label: "InternetOpen API", pattern: /InternetOpen|InternetOpenUrl|InternetReadFile/i, weight: 16, severity: "high", category: "network" },
  { label: "Suspicious URL", pattern: /https?:\/\//i, weight: 6, severity: "low", category: "network" },
  { label: "IP address literal", pattern: /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/i, weight: 8, severity: "medium", category: "network" },
  
  // Persistence - High severity
  { label: "Registry modification", pattern: /Reg(CreateKey|Delete|Write|Set)/i, weight: 12, severity: "high", category: "persistence" },
  { label: "Registry Run key", pattern: /Software\\(Microsoft\\)?Windows\\CurrentVersion\\Run/i, weight: 18, severity: "critical", category: "persistence" },
  { label: "Scheduled task creation", pattern: /schtasks(\.exe)?/i, weight: 16, severity: "high", category: "persistence" },
  { label: "Startup folder access", pattern: /Start\s*Menu\\Programs\\Startup/i, weight: 14, severity: "high", category: "persistence" },
  { label: "WMI event subscription", pattern: /(__EventFilter|__EventConsumer|__FilterToConsumerBinding)/i, weight: 18, severity: "critical", category: "persistence" },
  
  // File operations - Medium severity
  { label: "File writes", pattern: /Open\s+.+\s+For\s+Output/i, weight: 8, severity: "medium", category: "file" },
  { label: "File append/binary writes", pattern: /Open\s+.+\s+For\s+(Append|Binary)/i, weight: 8, severity: "medium", category: "file" },
  { label: "FileSystemObject", pattern: /Scripting\.FileSystemObject/i, weight: 10, severity: "medium", category: "file" },
  { label: "CreateTextFile", pattern: /CreateTextFile/i, weight: 8, severity: "medium", category: "file" },
  { label: "Kill/DeleteFile", pattern: /\bKill\s+|DeleteFile/i, weight: 6, severity: "low", category: "file" },
  { label: "FileCopy operation", pattern: /FileCopy\s/i, weight: 6, severity: "low", category: "file" },
  { label: "Temp folder access", pattern: /GetTempPath|Environ\s*\(\s*["']TEMP["']\s*\)/i, weight: 8, severity: "medium", category: "file" },
  
  // Obfuscation - Medium severity
  { label: "Base64 decoding", pattern: /FromBase64String/i, weight: 14, severity: "high", category: "obfuscation" },
  { label: "Chr obfuscation", pattern: /Chr\(\s*\d+\s*\)/i, weight: 10, severity: "medium", category: "obfuscation" },
  { label: "ChrW obfuscation", pattern: /ChrW\(\s*\d+\s*\)/i, weight: 10, severity: "medium", category: "obfuscation" },
  { label: "Asc character conversion", pattern: /Asc\(\s*["']/i, weight: 4, severity: "low", category: "obfuscation" },
  { label: "String reverse obfuscation", pattern: /StrReverse\s*\(/i, weight: 10, severity: "medium", category: "obfuscation" },
  { label: "Encoded command", pattern: /-EncodedCommand|-enc\s/i, weight: 20, severity: "critical", category: "obfuscation" },
  { label: "Eval/Execute usage", pattern: /\b(Eval|Execute|ExecuteGlobal)\b/i, weight: 12, severity: "high", category: "obfuscation" },
  { label: "CallByName dynamic call", pattern: /CallByName\s*\(/i, weight: 10, severity: "medium", category: "obfuscation" },
  { label: "Replace character shuffling", pattern: /Replace\s*\(.+,.+,.+\)/i, weight: 4, severity: "low", category: "obfuscation" },
  { label: "Split/Join reconstruction", pattern: /(Split|Join)\s*\(/i, weight: 4, severity: "low", category: "obfuscation" },
  
  // API declarations - Medium to High severity
  { label: "Binary API declarations", pattern: /Declare\s+(PtrSafe\s+)?Function/i, weight: 12, severity: "medium", category: "api" },
  { label: "VirtualProtect/RtlMoveMemory", pattern: /(VirtualProtect|RtlMoveMemory|CopyMemory)/i, weight: 16, severity: "critical", category: "api" },
  { label: "VirtualAlloc shellcode", pattern: /VirtualAlloc/i, weight: 18, severity: "critical", category: "api" },
  { label: "NtAllocateVirtualMemory", pattern: /NtAllocateVirtualMemory/i, weight: 20, severity: "critical", category: "api" },
  { label: "CreateThread injection", pattern: /CreateThread|CreateRemoteThread/i, weight: 18, severity: "critical", category: "api" },
  { label: "WriteProcessMemory", pattern: /WriteProcessMemory/i, weight: 18, severity: "critical", category: "api" },
  { label: "EnumWindows callback", pattern: /EnumWindows|EnumChildWindows/i, weight: 14, severity: "high", category: "api" },
  { label: "SetWindowsHookEx", pattern: /SetWindowsHookEx/i, weight: 16, severity: "high", category: "api" },
  { label: "GetProcAddress dynamic", pattern: /GetProcAddress/i, weight: 14, severity: "high", category: "api" },
  { label: "LoadLibrary", pattern: /LoadLibrary/i, weight: 10, severity: "medium", category: "api" },
  
  // WMI - High severity
  { label: "WMI access", pattern: /GetObject\s*\(\s*["']winmgmts:/i, weight: 16, severity: "high", category: "execution" },
  { label: "WMI Win32_Process", pattern: /Win32_Process/i, weight: 14, severity: "high", category: "execution" },
  { label: "WMI Process Create", pattern: /\.Create\s*\(/i, weight: 10, severity: "medium", category: "execution" },
  
  // Excel-specific
  { label: "Excel4 macro bridge", pattern: /ExecuteExcel4Macro/i, weight: 18, severity: "critical", category: "execution" },
  { label: "AutomationSecurity lowered", pattern: /AutomationSecurity\s*=\s*msoAutomationSecurityLow/i, weight: 14, severity: "high", category: "evasion" },
  { label: "Events disabled", pattern: /EnableEvents\s*=\s*False/i, weight: 8, severity: "medium", category: "evasion" },
  { label: "Screen updating disabled", pattern: /ScreenUpdating\s*=\s*False/i, weight: 4, severity: "low", category: "evasion" },
  { label: "Display alerts disabled", pattern: /DisplayAlerts\s*=\s*False/i, weight: 6, severity: "low", category: "evasion" },
  { label: "Application Visible false", pattern: /\.Visible\s*=\s*False/i, weight: 6, severity: "medium", category: "evasion" },
  { label: "VBProject manipulation", pattern: /VBProject\.References/i, weight: 10, severity: "high", category: "execution" },
  { label: "Excel Evaluate injection", pattern: /Application\.Evaluate/i, weight: 8, severity: "medium", category: "execution" },
  { label: "Application Run with string", pattern: /Application\.Run\s*\(/i, weight: 8, severity: "medium", category: "execution" },
  
  // Environment/System info
  { label: "Environment variable abuse", pattern: /Environ\s*\(/i, weight: 10, severity: "medium", category: "recon" },
  { label: "WScript.Network", pattern: /WScript\.Network/i, weight: 12, severity: "medium", category: "recon" },
  { label: "Computer name access", pattern: /ComputerName|WScript\.Network/i, weight: 6, severity: "low", category: "recon" },
  { label: "User name access", pattern: /UserName|Environ\s*\(\s*["']USERNAME["']\)/i, weight: 6, severity: "low", category: "recon" },
  { label: "GetSpecialFolder persistence", pattern: /(Shell\.SpecialFolders|CreateObject\s*\(\s*["']Scripting\.FileSystemObject["']\))/i, weight: 10, severity: "medium", category: "persistence" },
  
  // Credential access
  { label: "Credential prompt", pattern: /CredUI|GetPassword|PasswordChar/i, weight: 12, severity: "high", category: "credential" },
  { label: "Browser data access", pattern: /Login\s*Data|cookies\.sqlite/i, weight: 14, severity: "high", category: "credential" },
  
  // Anti-analysis
  { label: "Sleep/delay evasion", pattern: /\bSleep\s+\d{4,}|\bWait\s+\d{4,}/i, weight: 8, severity: "medium", category: "evasion" },
  { label: "Sandbox detection", pattern: /SbieDll|vmware|virtualbox|vbox/i, weight: 12, severity: "high", category: "evasion" },
  { label: "Debugger detection", pattern: /IsDebuggerPresent|CheckRemoteDebuggerPresent/i, weight: 14, severity: "high", category: "evasion" },
  { label: "Screen resolution check", pattern: /Screen\.Width|Screen\.Height/i, weight: 4, severity: "low", category: "evasion" },
];

// IOC extraction patterns
export const IOC_PATTERNS = {
  urls: /https?:\/\/[^\s"'<>\]\)]+/gi,
  ipv4: /\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/g,
  domains: /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|info|biz|xyz|top|online|site|club|ru|cn|tk|ml|ga|cf|gq|pw)\b/gi,
  emails: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g,
  filePaths: /[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n]+\\)*[^\\/:*?"<>|\r\n]*/g,
  registryKeys: /(?:HKEY_[A-Z_]+|HK[A-Z]{2})\\[^\s"']+/gi,
  base64Blobs: /[A-Za-z0-9+/]{50,}={0,2}/g,
  hexStrings: /(?:0x)?[0-9A-Fa-f]{32,}/g,
};

// Suspicious string patterns to extract
export const SUSPICIOUS_STRINGS = {
  commands: /(?:cmd|powershell|wscript|cscript|mshta|certutil|bitsadmin|curl|wget)[^\n"')]{5,}/gi,
  encodedPayloads: /-(?:e|enc|EncodedCommand)\s+[A-Za-z0-9+/=]{20,}/gi,
  sensitiveFiles: /(?:passwords?|credentials?|secrets?|tokens?)\.(?:txt|log|xml|json|ini)/gi,
};

export const RISK_LEVELS = [
  { min: 90, label: "Critical", color: "#ff5f6d", description: "Immediate threat - multiple high-severity indicators" },
  { min: 60, label: "High", color: "#ff8c42", description: "Significant risk - execution and evasion detected" },
  { min: 30, label: "Medium", color: "#ffc857", description: "Notable concerns - requires manual review" },
  { min: 1, label: "Low", color: "#6cd68d", description: "Minor indicators - likely benign but verify" },
  { min: 0, label: "Minimal", color: "#9aa5c2", description: "No significant indicators detected" },
];

export const FILE_TYPE_MAP = {
  ".docm": "Word (Macro)",
  ".docx": "Word",
  ".dotm": "Word Template (Macro)",
  ".doc": "Word (Legacy)",
  ".xlsm": "Excel (Macro)",
  ".xlsx": "Excel",
  ".xlsb": "Excel Binary",
  ".xltm": "Excel Template (Macro)",
  ".xlam": "Excel Add-in",
  ".xla": "Excel Add-in (Legacy)",
  ".xls": "Excel (Legacy)",
  ".pptm": "PowerPoint (Macro)",
  ".pptx": "PowerPoint",
  ".ppsm": "PowerPoint Show (Macro)",
  ".ppam": "PowerPoint Add-in",
  ".potm": "PowerPoint Template (Macro)",
  ".ppt": "PowerPoint (Legacy)",
};

// Category descriptions for UI
export const CATEGORY_INFO = {
  execution: { label: "Execution", icon: "⚡", description: "Code execution and process creation" },
  network: { label: "Network", icon: "🌐", description: "Network communication and downloads" },
  persistence: { label: "Persistence", icon: "📌", description: "System persistence mechanisms" },
  file: { label: "File Operations", icon: "📁", description: "File system access and modifications" },
  obfuscation: { label: "Obfuscation", icon: "🔒", description: "Code obfuscation and encoding" },
  api: { label: "API Abuse", icon: "⚙️", description: "Windows API declarations and calls" },
  evasion: { label: "Evasion", icon: "👁️", description: "Security and analysis evasion" },
  recon: { label: "Reconnaissance", icon: "🔍", description: "System and user information gathering" },
  credential: { label: "Credentials", icon: "🔑", description: "Credential access and theft" },
};

// ============================================================================
// LEGITIMATE PATTERN RULES
// These patterns indicate normal, benign VBA macro usage
// ============================================================================

export const LEGITIMATE_PATTERNS = [
  // Standard Excel operations - very common in business macros
  { label: "Range/Cells manipulation", pattern: /\b(Range|Cells|ActiveCell)\s*\(/i, weight: 5, category: "excel" },
  { label: "Worksheet operations", pattern: /\b(Worksheets?|ActiveSheet|Sheets)\s*[\.(]/i, weight: 5, category: "excel" },
  { label: "Workbook operations", pattern: /\b(Workbooks?|ActiveWorkbook|ThisWorkbook)\s*[\.(]/i, weight: 5, category: "excel" },
  { label: "Cell formatting", pattern: /\.(Font|Interior|Borders|NumberFormat|Style)\s*[=.]/i, weight: 4, category: "excel" },
  { label: "Row/Column operations", pattern: /\.(Rows|Columns|EntireRow|EntireColumn)/i, weight: 4, category: "excel" },
  { label: "Named ranges", pattern: /\bNames\s*\(|\.Name\s*=/i, weight: 3, category: "excel" },
  { label: "Charts/PivotTables", pattern: /\b(Charts?|PivotTable|ChartObjects?)\b/i, weight: 4, category: "excel" },
  { label: "Data validation", pattern: /\.Validation\.(Add|Modify)/i, weight: 3, category: "excel" },
  { label: "AutoFilter/Sort", pattern: /\.(AutoFilter|Sort)\b/i, weight: 4, category: "excel" },
  { label: "Find/Replace", pattern: /\.(Find|Replace)\s*\(/i, weight: 3, category: "excel" },
  { label: "Copy/Paste operations", pattern: /\.(Copy|Paste|PasteSpecial)\b/i, weight: 4, category: "excel" },
  { label: "Formula assignment", pattern: /\.(Formula|FormulaR1C1|Value)\s*=/i, weight: 5, category: "excel" },
  
  // Standard Word operations
  { label: "Document operations", pattern: /\b(Documents?|ActiveDocument|ThisDocument)\s*[\.(]/i, weight: 5, category: "word" },
  { label: "Paragraph/Selection", pattern: /\b(Selection|Paragraphs?|Words?)\s*[\.(]/i, weight: 4, category: "word" },
  { label: "Bookmarks", pattern: /\bBookmarks?\b/i, weight: 3, category: "word" },
  { label: "Tables in Word", pattern: /\.Tables?\s*[\.(]/i, weight: 3, category: "word" },
  { label: "Content controls", pattern: /ContentControls?/i, weight: 3, category: "word" },
  
  // User interaction - indicates user-facing functionality
  { label: "MsgBox (user prompts)", pattern: /\bMsgBox\s*\(/i, weight: 6, category: "ui" },
  { label: "InputBox (user input)", pattern: /\bInputBox\s*\(/i, weight: 6, category: "ui" },
  { label: "UserForm display", pattern: /\.(Show|Hide)\b|UserForm/i, weight: 5, category: "ui" },
  { label: "Dialog boxes", pattern: /\bApplication\.Dialogs/i, weight: 4, category: "ui" },
  { label: "File dialog", pattern: /\.FileDialog\b|GetOpenFilename|GetSaveAsFilename/i, weight: 5, category: "ui" },
  { label: "Status bar updates", pattern: /Application\.StatusBar/i, weight: 3, category: "ui" },
  
  // Error handling - professional code practice
  { label: "Error handling", pattern: /On\s+Error\s+(Resume|GoTo)/i, weight: 4, category: "structure" },
  { label: "Error object access", pattern: /Err\.(Number|Description|Clear)/i, weight: 3, category: "structure" },
  
  // Code structure - indicates well-written macros
  { label: "Option Explicit", pattern: /Option\s+Explicit/i, weight: 4, category: "structure" },
  { label: "Option Compare", pattern: /Option\s+Compare/i, weight: 2, category: "structure" },
  { label: "Private/Public declarations", pattern: /\b(Private|Public)\s+(Sub|Function|Const|Type)/i, weight: 3, category: "structure" },
  { label: "With blocks", pattern: /\bWith\s+.+\r?\n/i, weight: 3, category: "structure" },
  { label: "Type definitions", pattern: /\bType\s+\w+/i, weight: 3, category: "structure" },
  { label: "Enum definitions", pattern: /\bEnum\s+\w+/i, weight: 3, category: "structure" },
  { label: "Const declarations", pattern: /\bConst\s+\w+\s*=/i, weight: 3, category: "structure" },
  { label: "Comments present", pattern: /^\s*[']/m, weight: 2, category: "structure" },
  { label: "Rem comments", pattern: /\bRem\s+/i, weight: 2, category: "structure" },
  
  // Standard data operations
  { label: "Array operations", pattern: /\b(Array|UBound|LBound|ReDim)\s*\(/i, weight: 3, category: "data" },
  { label: "String functions", pattern: /\b(Left|Right|Mid|Len|Trim|LCase|UCase)\s*\(/i, weight: 4, category: "data" },
  { label: "Date/Time functions", pattern: /\b(Date|Time|Now|DateAdd|DateDiff|Format)\s*[\(\b]/i, weight: 4, category: "data" },
  { label: "Math functions", pattern: /\b(Round|Int|Abs|Rnd|Sgn)\s*\(/i, weight: 3, category: "data" },
  { label: "Type conversion", pattern: /\b(CStr|CInt|CLng|CDbl|CBool|CDate|CVar)\s*\(/i, weight: 4, category: "data" },
  { label: "IsEmpty/IsNull checks", pattern: /\b(IsEmpty|IsNull|IsNumeric|IsDate|IsArray)\s*\(/i, weight: 3, category: "data" },
  
  // Database operations (common in business)
  { label: "ADO Recordset", pattern: /ADODB\.Recordset|\.Open\s+.*SELECT/i, weight: 4, category: "data" },
  { label: "SQL queries", pattern: /\b(SELECT|INSERT|UPDATE|DELETE)\s+.*(FROM|INTO|SET)/i, weight: 3, category: "data" },
  { label: "Connection strings", pattern: /Provider\s*=|Data\s*Source\s*=/i, weight: 3, category: "data" },
  
  // Outlook operations (legitimate email automation)
  { label: "Outlook automation", pattern: /Outlook\.Application|\.CreateItem\s*\(0\)/i, weight: 4, category: "office" },
  { label: "MailItem operations", pattern: /\.To\s*=|\.Subject\s*=|\.Body\s*=/i, weight: 3, category: "office" },
  { label: "Send email", pattern: /\.Send\b|\.Display\b/i, weight: 3, category: "office" },
  
  // Printing and reporting
  { label: "Print operations", pattern: /\.Print(Out|Preview)?\b/i, weight: 4, category: "office" },
  { label: "Page setup", pattern: /\.PageSetup\./i, weight: 3, category: "office" },
  { label: "Export to PDF", pattern: /ExportAsFixedFormat|\.PDF\b/i, weight: 3, category: "office" },
  
  // Application control (benign)
  { label: "Screen updating control", pattern: /Application\.ScreenUpdating/i, weight: 2, category: "performance" },
  { label: "Calculation control", pattern: /Application\.Calculation/i, weight: 2, category: "performance" },
  { label: "EnableEvents control", pattern: /Application\.EnableEvents/i, weight: 2, category: "performance" },
  { label: "Undo disable", pattern: /Application\.Undo/i, weight: 2, category: "performance" },
];

// Benign auto-triggers - these are commonly used legitimately
export const BENIGN_TRIGGER_CONTEXTS = [
  // Common legitimate trigger purposes
  { pattern: /Workbook_Open[\s\S]{0,500}(MsgBox|Application\.(ScreenUpdating|Calculate)|ThisWorkbook\.(Worksheets|Sheets))/i, label: "Workbook_Open with standard operations" },
  { pattern: /Worksheet_Change[\s\S]{0,300}(Target\.(Address|Value|Column|Row)|Intersect)/i, label: "Worksheet_Change with cell targeting" },
  { pattern: /Worksheet_SelectionChange[\s\S]{0,200}(Target|Selection)/i, label: "Selection change handler" },
  { pattern: /Auto_Open[\s\S]{0,400}(MsgBox|UserForm|\.Activate)/i, label: "Auto_Open with user interaction" },
];

// High-risk combinations that strongly indicate malicious intent
export const MALICIOUS_COMBOS = [
  { patterns: [/Shell\s*\(/i, /PowerShell/i], label: "Shell + PowerShell combo", weight: 25 },
  { patterns: [/CreateObject.*WScript\.Shell/i, /\.Run\s/i], label: "WScript.Shell.Run", weight: 25 },
  { patterns: [/MSXML2\.(XMLHTTP|ServerXMLHTTP)/i, /\.Open\s/i, /\.Send\s/i], label: "HTTP request chain", weight: 20 },
  { patterns: [/ADODB\.Stream/i, /(\.Write|\.SaveToFile)/i], label: "Stream write to file", weight: 22 },
  { patterns: [/VirtualAlloc/i, /RtlMoveMemory|CopyMemory/i], label: "Memory allocation + copy (shellcode)", weight: 30 },
  { patterns: [/CreateThread/i, /VirtualAlloc/i], label: "Thread creation + allocation", weight: 30 },
  { patterns: [/URLDownloadToFile/i, /Shell\s*\(/i], label: "Download + Execute", weight: 28 },
  { patterns: [/Environ/i, /(TEMP|APPDATA|USERPROFILE)/i, /\.exe/i], label: "Env path + executable", weight: 20 },
  { patterns: [/FromBase64String/i, /Execute|Eval/i], label: "Base64 decode + execute", weight: 25 },
  { patterns: [/-enc\s|-EncodedCommand/i, /PowerShell/i], label: "Encoded PowerShell", weight: 28 },
  { patterns: [/Registry/i, /Run\s*$/i], label: "Registry Run key persistence", weight: 22 },
  { patterns: [/schtasks/i, /\/create/i], label: "Scheduled task creation", weight: 20 },
];
