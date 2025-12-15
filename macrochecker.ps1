param(
    [Parameter(Position = 0)]
    [string]$Path,
    [switch]$Gui
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$isWindows = [System.Runtime.InteropServices.RuntimeInformation]::IsOSPlatform([System.Runtime.InteropServices.OSPlatform]::Windows)

if (-not $Path -and -not $Gui) {
    $Gui = $true
}

function Write-AnalysisLog {
    param(
        [System.Collections.Generic.List[string]]$Log,
        [string]$Message
    )

    if ($null -eq $Log) { return }
    $Log.Add("[{0}] {1}" -f (Get-Date).ToString("HH:mm:ss"), $Message)
}

function Get-OfficeAppType {
    param([string]$Extension)

    if (-not $Extension) { return "Unknown" }
    switch ($Extension.ToLowerInvariant()) {
        ".docm" { return "Word" }
        ".dotm" { return "Word" }
        ".xlsm" { return "Excel" }
        ".xlsb" { return "Excel" }
        ".xltm" { return "Excel" }
        ".xlam" { return "Excel" }
        ".xla"  { return "Excel" }
        ".pptm" { return "PowerPoint" }
        ".ppsm" { return "PowerPoint" }
        ".ppam" { return "PowerPoint" }
        ".potm" { return "PowerPoint" }
        default  { return "Unknown" }
    }
}

function Test-DefenderAvailable {
    return [bool](Get-Command -Name Start-MpScan -ErrorAction SilentlyContinue)
}

function Invoke-DefenderScan {
    param(
        [string]$Path,
        [System.Collections.Generic.List[string]]$Log,
        [System.Collections.Generic.List[string]]$Errors,
        [scriptblock]$ProgressCallback
    )

    if (-not (Test-DefenderAvailable)) {
        Write-AnalysisLog $Log "Microsoft Defender cmdlets unavailable; skipping AV scan."
        return @()
    }

    try {
        if ($ProgressCallback) { & $ProgressCallback 25 "Running Microsoft Defender scan..." }
        Write-AnalysisLog $Log "Running Microsoft Defender custom scan..."
        Start-MpScan -ScanPath $Path -ScanType CustomScan -ErrorAction Stop | Out-Null
        Start-Sleep -Milliseconds 300
        $threats = Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.Resources -like "*$Path*" }
        $threatArray = @($threats)
        if ($threatArray.Count -gt 0) {
            Write-AnalysisLog $Log "Defender reported $($threatArray.Count) finding(s) targeting this file."
        }
        else {
            Write-AnalysisLog $Log "Defender reported no known threats."
        }
        return $threatArray
    }
    catch {
        $message = "Microsoft Defender scan failed: $($_.Exception.Message)"
        $Errors.Add($message)
        Write-AnalysisLog $Log $message
        return @()
    }
}

function Invoke-ComRelease {
    param($ComObject)

    if ($null -ne $ComObject) {
        try {
            [void][System.Runtime.Interopservices.Marshal]::FinalReleaseComObject($ComObject)
        }
        catch { }
    }
}

function Get-VbaCode {
    param(
        [string]$Path,
        [string]$AppType,
        [System.Collections.Generic.List[string]]$Errors,
        [System.Collections.Generic.List[string]]$Log
    )

    $codeCollector = New-Object System.Collections.Generic.List[string]
    $moduleCount = 0

    switch ($AppType) {
        "Word" {
            $word = $null
            $doc = $null
            try {
                Write-AnalysisLog $Log "Opening document via Word automation."
                $word = New-Object -ComObject Word.Application
                $word.Visible = $false
                $doc = $word.Documents.Open($Path, $false, $true)
                if ($doc.VBProject -ne $null) {
                    foreach ($comp in $doc.VBProject.VBComponents) {
                        $moduleCount++
                        $codeCollector.Add($comp.CodeModule.Lines(1, $comp.CodeModule.CountOfLines))
                    }
                }
                else {
                    $Errors.Add("No VBProject found in Word document.")
                }
            }
            catch {
                $Errors.Add("Word extraction failed: $($_.Exception.Message)")
            }
            finally {
                if ($doc) { $doc.Close() }
                if ($word) { $word.Quit() }
                Invoke-ComRelease $doc
                Invoke-ComRelease $word
            }
        }
        "Excel" {
            $excel = $null
            $wb = $null
            try {
                Write-AnalysisLog $Log "Opening workbook via Excel automation."
                $excel = New-Object -ComObject Excel.Application
                $excel.Visible = $false
                $wb = $excel.Workbooks.Open($Path, $null, $true)
                if ($wb.VBProject -ne $null) {
                    foreach ($comp in $wb.VBProject.VBComponents) {
                        $moduleCount++
                        $codeCollector.Add($comp.CodeModule.Lines(1, $comp.CodeModule.CountOfLines))
                    }
                }
                else {
                    $Errors.Add("No VBProject found in workbook.")
                }
            }
            catch {
                $Errors.Add("Excel extraction failed: $($_.Exception.Message)")
            }
            finally {
                if ($wb) { $wb.Close($false) }
                if ($excel) { $excel.Quit() }
                Invoke-ComRelease $wb
                Invoke-ComRelease $excel
            }
        }
        "PowerPoint" {
            $ppt = $null
            $pres = $null
            try {
                Write-AnalysisLog $Log "Opening presentation via PowerPoint automation."
                $ppt = New-Object -ComObject PowerPoint.Application
                $ppt.Visible = $false
                $pres = $ppt.Presentations.Open($Path, $true, $true, $false)
                if ($pres.VBProject -ne $null) {
                    foreach ($comp in $pres.VBProject.VBComponents) {
                        $moduleCount++
                        $codeCollector.Add($comp.CodeModule.Lines(1, $comp.CodeModule.CountOfLines))
                    }
                }
                else {
                    $Errors.Add("No VBProject found in presentation.")
                }
            }
            catch {
                $Errors.Add("PowerPoint extraction failed: $($_.Exception.Message)")
            }
            finally {
                if ($pres) { $pres.Close() }
                if ($ppt) { $ppt.Quit() }
                Invoke-ComRelease $pres
                Invoke-ComRelease $ppt
            }
        }
        default {
            $Errors.Add("Unknown or unsupported Office type for VBA extraction.")
        }
    }

    return [pscustomobject]@{
        ModuleCount = $moduleCount
        Text        = ($codeCollector -join "`r`n")
    }
}

function Analyze-VbaCode {
    param([string]$CodeText)

    $autoTriggers = New-Object System.Collections.Generic.List[string]
    $suspicious   = New-Object System.Collections.Generic.List[string]
    $score = 0

    $normalized = ($CodeText -replace "`r", "`n")
    $lines = $normalized -split "`n"
    $lengthStats = $lines | ForEach-Object { $_.Length }
    $avgLength = if ($lengthStats -and $lengthStats.Count -gt 0) {
        [Math]::Round((($lengthStats | Measure-Object -Average).Average), 2)
    } else { 0 }

    $entropy = 0
    if ($CodeText.Length -gt 0) {
        $charGroups = $CodeText.ToCharArray() | Group-Object
        foreach ($group in $charGroups) {
            $p = $group.Count / $CodeText.Length
            $entropy -= $p * ([Math]::Log($p, 2))
        }
        $entropy = [Math]::Round($entropy, 2)
    }

    $autoRules = @(
        @{ Label = "Word: AutoOpen";              Pattern = "Sub\s+AutoOpen";          Weight = 15 },
        @{ Label = "Word: Document_Open";         Pattern = "Document_Open";            Weight = 12 },
        @{ Label = "Word: Document_Close";        Pattern = "Document_Close";           Weight = 8  },
        @{ Label = "Excel: Workbook_Open";        Pattern = "Workbook_Open";            Weight = 15 },
        @{ Label = "Excel: Workbook_BeforeClose"; Pattern = "Workbook_BeforeClose";     Weight = 10 },
        @{ Label = "Excel: Auto_Open";            Pattern = "Auto_Open";                Weight = 8  },
        @{ Label = "Excel: Worksheet_Activate";   Pattern = "Worksheet_Activate";       Weight = 6  },
        @{ Label = "PowerPoint: Presentation_Open"; Pattern = "Presentation_Open";     Weight = 12 },
        @{ Label = "PowerPoint: SlideShowBegin";  Pattern = "SlideShowBegin";           Weight = 6  }
    )

    foreach ($rule in $autoRules) {
        if ($CodeText -match $rule.Pattern) {
            if (-not $autoTriggers.Contains($rule.Label)) {
                $autoTriggers.Add($rule.Label)
                $score += $rule.Weight
            }
        }
    }

    $indicatorRules = @(
        @{ Label = "Shell execution";             Pattern = "Shell\s*\(";                                      Weight = 15 },
        @{ Label = "WScript.Shell";               Pattern = "WScript\.Shell";                                   Weight = 18 },
        @{ Label = "CreateObject usage";          Pattern = "CreateObject\s*\(";                                Weight = 10 },
        @{ Label = "PowerShell invocation";       Pattern = "PowerShell(\.exe)?";                               Weight = 22 },
        @{ Label = "MSXML HTTP client";           Pattern = "MSXML2\.(XMLHTTP|ServerXMLHTTP)";                  Weight = 15 },
        @{ Label = "ADODB.Stream";                Pattern = "ADODB\.Stream";                                   Weight = 20 },
        @{ Label = "URLDownloadToFile";           Pattern = "URLDownloadToFile";                                Weight = 18 },
        @{ Label = "WinHTTP request";             Pattern = "WinHttp\.WinHttpRequest";                          Weight = 14 },
        @{ Label = "Registry modification";       Pattern = "Reg(CreateKey|Delete|Write|Set)";                  Weight = 12 },
        @{ Label = "Environment variable abuse";  Pattern = "Environ\s*\(";                                   Weight = 10 },
        @{ Label = "Base64 decoding";             Pattern = "FromBase64String";                                 Weight = 14 },
        @{ Label = "Long base64 blob";            Pattern = "[A-Za-z0-9+/]{120,}={0,2}";                       Weight = 14 },
        @{ Label = "Chr obfuscation";             Pattern = "Chr\(\s*\d+\s*\)";                              Weight = 10 },
        @{ Label = "String reverse obfuscation";  Pattern = "StrReverse\s*\(";                                  Weight = 10 },
        @{ Label = "Eval/Execute usage";          Pattern = "\b(Eval|Execute|ExecuteGlobal)\b";               Weight = 12 },
        @{ Label = "Binary API declarations";     Pattern = "Declare\s+(PtrSafe\s+)?Function";                 Weight = 12 },
        @{ Label = "File writes";                 Pattern = "Open\s+.+\s+For\s+Output";                       Weight = 8  },
        @{ Label = "Suspicious URL";              Pattern = "https?://";                                       Weight = 6  },
        @{ Label = "Download cradle";             Pattern = "URLMON\.DLL";                                     Weight = 16 },
        @{ Label = "Encoded command";             Pattern = "-EncodedCommand";                                 Weight = 20 },
    @{ Label = "Process launch";              Pattern = 'CreateObject\s*\(\s*"WScript\.Shell"\s*\).+Run'; Weight = 16 }
    )

    foreach ($rule in $indicatorRules) {
        if ($CodeText -match $rule.Pattern) {
            if (-not $suspicious.Contains($rule.Label)) {
                $suspicious.Add($rule.Label)
                $score += $rule.Weight
            }
        }
    }

    $heuristics = [ordered]@{
        LineCount            = $lines.Length
        AverageLineLength    = $avgLength
        Entropy              = $entropy
        LongBase64Detected   = ($CodeText -match "[A-Za-z0-9+/]{200,}={0,2}")
        BinaryBytesDetected  = ($CodeText -match "[\x00-\x08\x0B\x0C\x0E-\x1F]")
        AutoTriggerCount     = $autoTriggers.Count
        SuspiciousHitCount   = $suspicious.Count
    }

    return [pscustomobject]@{
        AutoRunTriggers   = $autoTriggers
        SuspiciousPatterns = $suspicious
        Score             = $score
        Heuristics        = $heuristics
    }
}

function Get-RiskLevel {
    param([int]$Score)

    if ($Score -ge 90) { return "Critical" }
    elseif ($Score -ge 60) { return "High" }
    elseif ($Score -ge 30) { return "Medium" }
    elseif ($Score -gt 0) { return "Low" }
    else { return "Minimal" }
}

function Invoke-MacroAnalysis {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [scriptblock]$ProgressCallback
    )

    $result = [pscustomobject]@{
        Path               = $null
        AppType            = "Unknown"
        RiskScore          = 0
        RiskLevel          = "Minimal"
        AutoRunTriggers    = New-Object System.Collections.Generic.List[string]
        SuspiciousPatterns = New-Object System.Collections.Generic.List[string]
        Errors             = New-Object System.Collections.Generic.List[string]
        Log                = New-Object System.Collections.Generic.List[string]
        DefenderFindings   = @()
        MacroModuleCount   = 0
        Heuristics         = @{}
    }

    $invokeProgress = {
        param($percent, $message)
        $pct = [Math]::Max([Math]::Min([int]$percent, 100), 0)
        if ($ProgressCallback) { & $ProgressCallback $pct $message }
    }

    $invokeProgress.Invoke(5, "Validating input path...")
    if (-not (Test-Path $Path -PathType Leaf)) {
        throw "File not found: $Path"
    }
    $resolvedPath = (Resolve-Path $Path).Path
    $result.Path = $resolvedPath
    Write-AnalysisLog $result.Log "Analyzing $resolvedPath"

    $result.AppType = Get-OfficeAppType -Extension ([System.IO.Path]::GetExtension($resolvedPath))
    Write-AnalysisLog $result.Log "Detected Office type: $($result.AppType)"
    $invokeProgress.Invoke(15, "Detected $($result.AppType) document")

    $result.DefenderFindings = Invoke-DefenderScan -Path $resolvedPath -Log $result.Log -Errors $result.Errors -ProgressCallback $invokeProgress

    $invokeProgress.Invoke(45, "Extracting VBA macros...")
    $extraction = Get-VbaCode -Path $resolvedPath -AppType $result.AppType -Errors $result.Errors -Log $result.Log
    $result.MacroModuleCount = $extraction.ModuleCount

    if ([string]::IsNullOrWhiteSpace($extraction.Text)) {
        Write-AnalysisLog $result.Log "No VBA code found or extraction was blocked."
        $invokeProgress.Invoke(100, "Analysis complete (no macros)")
        return $result
    }

    $invokeProgress.Invoke(70, "Running heuristic analysis...")
    $analysis = Analyze-VbaCode -CodeText $extraction.Text
    $result.AutoRunTriggers = $analysis.AutoRunTriggers
    $result.SuspiciousPatterns = $analysis.SuspiciousPatterns
    $result.Heuristics = $analysis.Heuristics
    $result.RiskScore = $analysis.Score

    if (@($result.DefenderFindings).Count -gt 0) {
        $result.RiskScore += 40
    }
    if ($result.AutoRunTriggers.Count -gt 0 -and $result.SuspiciousPatterns.Count -gt 0) {
        $result.RiskScore += 10
    }
    if ($result.SuspiciousPatterns.Count -ge 8) {
        $result.RiskScore += 10
    }

    $result.RiskLevel = Get-RiskLevel -Score $result.RiskScore
    Write-AnalysisLog $result.Log "Heuristic score: $($result.RiskScore) => $($result.RiskLevel)"

    $invokeProgress.Invoke(100, "Analysis complete")
    return $result
}

function Show-ConsoleResult {
    param([pscustomobject]$Result)

    Write-Host "=== Macro triage for: $($Result.Path) ==="
    Write-Host "Type               : $($Result.AppType)"
    Write-Host "Risk level         : $($Result.RiskLevel) (score $($Result.RiskScore))"
    Write-Host "Macro modules      : $($Result.MacroModuleCount)"
    $autoText = if ($Result.AutoRunTriggers.Count -gt 0) { $Result.AutoRunTriggers -join ', ' } else { 'None' }
    $suspText = if ($Result.SuspiciousPatterns.Count -gt 0) { $Result.SuspiciousPatterns -join ', ' } else { 'None' }
    Write-Host "Auto-run triggers  : $autoText"
    Write-Host "Suspicious hits    : $suspText"

    if (@($Result.DefenderFindings).Count -gt 0) {
        Write-Warning "Microsoft Defender reported the following detections:"
        $Result.DefenderFindings | Select-Object DetectionTime, ThreatName, Resources | Format-List
    }
    else {
        Write-Host "Defender findings  : None or scan unavailable"
    }

    if ($Result.Errors.Count -gt 0) {
        Write-Host "`n[!] Errors / notes:"
        $Result.Errors | ForEach-Object { Write-Host "    $_" }
    }

    if ($Result.Log.Count -gt 0) {
        Write-Host "`n[+] Activity log:"
        $Result.Log | ForEach-Object { Write-Host "    $_" }
    }

    Write-Host "`n=== Triage complete. Use this as input, not a final verdict. ==="
}

function Restart-InStaIfNeeded {
    param(
        [string]$Path,
        [switch]$Gui
    )

    $psExe = (Get-Process -Id $PID).Path
    $args = New-Object System.Collections.Generic.List[string]
    $args.Add('-NoLogo')
    $args.Add('-Sta')
    $args.Add('-File')
    $args.Add("`"$PSCommandPath`"")
    if ($Path) {
        $args.Add('-Path')
        $args.Add("`"$Path`"")
    }
    if ($Gui) { $args.Add('-Gui') }

    Start-Process -FilePath $psExe -ArgumentList $args | Out-Null
}

function Start-MacroCheckerGui {
    param([string]$DefaultPath)

    if (-not $isWindows) {
        throw "The GUI requires Windows with WPF support."
    }

    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase | Out-Null

    [xml]$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Macro Checker" Height="720" Width="980" Background="#FF0F1720" WindowStartupLocation="CenterScreen">
    <Grid Margin="24">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="140"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
        </Grid.RowDefinitions>

        <StackPanel Grid.Row="0" Margin="0,0,0,16">
            <TextBlock Text="Macro triage workstation" FontSize="28" FontWeight="Bold" Foreground="White"/>
            <TextBlock Text="Drop a macro-enabled Office file, then run the static analyzer." Foreground="#FF9FB4C7" Margin="0,6,0,0"/>
        </StackPanel>

        <Border x:Name="DropZone" Grid.Row="1" CornerRadius="12" Background="#1AFFFFFF" BorderBrush="#33FFFFFF" BorderThickness="1" AllowDrop="True">
            <DockPanel>
                <StackPanel HorizontalAlignment="Center" VerticalAlignment="Center">
                    <TextBlock Text="Drag & drop a file here" FontSize="20" Foreground="#FFE2E8F0" HorizontalAlignment="Center"/>
                    <TextBlock Text=".docm, .xlsm, .pptm and friends" Foreground="#FF9FB4C7" HorizontalAlignment="Center"/>
                </StackPanel>
            </DockPanel>
        </Border>

        <Grid Grid.Row="2" Margin="0,18,0,0">
            <Grid.ColumnDefinitions>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="150"/>
            </Grid.ColumnDefinitions>
            <TextBox x:Name="PathTextBox" Grid.Column="0" Height="36" Margin="0,0,12,0" Padding="10" Background="#FF141C27" Foreground="White" BorderBrush="#334A647E"/>
            <Button x:Name="BrowseButton" Grid.Column="1" Content="Browse..." Height="36" Background="#FF1F6FEB" Foreground="White" BorderThickness="0"/>
        </Grid>

        <Grid Grid.Row="3" Margin="0,18,0,0">
            <Grid.ColumnDefinitions>
                <ColumnDefinition Width="Auto"/>
                <ColumnDefinition Width="*"/>
            </Grid.ColumnDefinitions>
            <Button x:Name="ScanButton" Grid.Column="0" Content="Run scan" Width="140" Height="40" Background="#FF2EA043" Foreground="White" BorderThickness="0"/>
            <StackPanel Grid.Column="1" Orientation="Vertical" Margin="16,0,0,0">
                <ProgressBar x:Name="ScanProgress" Height="8" Minimum="0" Maximum="100" Value="0" Foreground="#FF2EA043" Background="#331D2633"/>
                <TextBlock x:Name="ProgressLabel" Text="Idle" Foreground="#FF9FB4C7" Margin="0,6,0,0"/>
            </StackPanel>
        </Grid>

        <Grid Grid.Row="4" Margin="0,24,0,0">
            <Grid.ColumnDefinitions>
                <ColumnDefinition Width="2*"/>
                <ColumnDefinition Width="3*"/>
            </Grid.ColumnDefinitions>

            <Border x:Name="RiskCard" Grid.Column="0" Background="#FF182430" CornerRadius="14" Padding="18" Margin="0,0,18,0">
                <StackPanel>
                    <TextBlock Text="Risk level" Foreground="#FF9FB4C7"/>
                    <TextBlock x:Name="RiskLevelText" Text="-" FontSize="32" FontWeight="Bold" Foreground="White"/>
                    <TextBlock x:Name="RiskScoreText" Text="Score: 0" Foreground="#FF9FB4C7"/>
                </StackPanel>
            </Border>

            <Border Grid.Column="1" Background="#FF141C27" CornerRadius="14" Padding="18">
                <StackPanel>
                    <TextBlock Text="Summary" Foreground="#FF9FB4C7"/>
                    <TextBlock x:Name="TypeText" Text="Type: -" Foreground="White" Margin="0,4,0,0"/>
                    <TextBlock x:Name="ModuleText" Text="Macro modules: -" Foreground="White" Margin="0,2,0,0"/>
                    <TextBlock x:Name="DefenderBadge" Text="Defender: not run" Foreground="#FF9FB4C7" Margin="0,6,0,0"/>
                </StackPanel>
            </Border>
        </Grid>

        <Grid Grid.Row="5" Margin="0,24,0,0">
            <Grid.RowDefinitions>
                <RowDefinition Height="220"/>
                <RowDefinition Height="*"/>
            </Grid.RowDefinitions>

            <Grid Grid.Row="0" Margin="0,0,0,12">
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="1*"/>
                    <ColumnDefinition Width="1*"/>
                </Grid.ColumnDefinitions>

                <StackPanel Grid.Column="0" Margin="0,0,12,0">
                    <TextBlock Text="Auto-run triggers" Foreground="#FF9FB4C7"/>
                    <ListBox x:Name="AutoList" Background="#FF141C27" Foreground="White" BorderBrush="#332EA043" />
                </StackPanel>

                <StackPanel Grid.Column="1">
                    <TextBlock Text="Suspicious indicators" Foreground="#FF9FB4C7"/>
                    <ListBox x:Name="SuspiciousList" Background="#FF141C27" Foreground="White" BorderBrush="#33F85149"/>
                </StackPanel>
            </Grid>

            <StackPanel Grid.Row="1">
                <TextBlock Text="Activity log" Foreground="#FF9FB4C7"/>
                <TextBox x:Name="LogTextBox" Background="#FF111822" Foreground="#FFE2E8F0" Height="200" TextWrapping="Wrap" AcceptsReturn="True" VerticalScrollBarVisibility="Auto" IsReadOnly="True" FontFamily="Consolas"/>
            </StackPanel>
        </Grid>
    </Grid>
</Window>
"@

    $reader = New-Object System.Xml.XmlNodeReader $xaml
    $window = [Windows.Markup.XamlReader]::Load($reader)

    $controls = [ordered]@{
        PathTextBox    = $window.FindName('PathTextBox')
        BrowseButton   = $window.FindName('BrowseButton')
        ScanButton     = $window.FindName('ScanButton')
        ProgressBar    = $window.FindName('ScanProgress')
        ProgressLabel  = $window.FindName('ProgressLabel')
        DropZone       = $window.FindName('DropZone')
        RiskCard       = $window.FindName('RiskCard')
        RiskLevelText  = $window.FindName('RiskLevelText')
        RiskScoreText  = $window.FindName('RiskScoreText')
        TypeText       = $window.FindName('TypeText')
        ModuleText     = $window.FindName('ModuleText')
        DefenderBadge  = $window.FindName('DefenderBadge')
        AutoList       = $window.FindName('AutoList')
        SuspiciousList = $window.FindName('SuspiciousList')
        LogTextBox     = $window.FindName('LogTextBox')
    }

    if ($DefaultPath) {
        $controls.PathTextBox.Text = $DefaultPath
    }

    $brushConverter = New-Object System.Windows.Media.BrushConverter
    $riskBrushes = @{
        "Minimal" = $brushConverter.ConvertFromString('#FF182430')
        "Low"     = $brushConverter.ConvertFromString('#FF113322')
        "Medium"  = $brushConverter.ConvertFromString('#FF33260F')
        "High"    = $brushConverter.ConvertFromString('#FF3B1B13')
        "Critical"= $brushConverter.ConvertFromString('#FF4B1111')
    }

    $worker = New-Object System.ComponentModel.BackgroundWorker
    $worker.WorkerReportsProgress = $true

    $worker.Add_DoWork({
        param($sender, $args)
        $analysis = Invoke-MacroAnalysis -Path $args.Argument -ProgressCallback {
            param($percent, $message)
            $sender.ReportProgress($percent, $message)
        }
        $args.Result = $analysis
    })

    $worker.Add_ProgressChanged({
        param($sender, $args)
        $controls.ProgressBar.Value = $args.ProgressPercentage
        $controls.ProgressLabel.Text = $args.UserState
    })

    $worker.Add_RunWorkerCompleted({
        param($sender, $args)
        $controls.PathTextBox.IsEnabled = $true
        $controls.BrowseButton.IsEnabled = $true
        $controls.ScanButton.IsEnabled = $true

        if ($args.Error) {
            $controls.ProgressLabel.Text = "Scan failed"
            [System.Windows.MessageBox]::Show($args.Error.Message, "Scan failed", [System.Windows.MessageBoxButton]::OK, [System.Windows.MessageBoxImage]::Error) | Out-Null
            return
        }

        $result = $args.Result
        $risk = $result.RiskLevel
        if ($riskBrushes.ContainsKey($risk)) {
            $controls.RiskCard.Background = $riskBrushes[$risk]
        }
        else {
            $controls.RiskCard.Background = $riskBrushes['Minimal']
        }
        $controls.RiskLevelText.Text = $risk
        $controls.RiskScoreText.Text = "Score: {0}" -f $result.RiskScore
        $controls.TypeText.Text = "Type: {0}" -f $result.AppType
        $controls.ModuleText.Text = "Macro modules: {0}" -f $result.MacroModuleCount
        if (@($result.DefenderFindings).Count -gt 0) {
            $controls.DefenderBadge.Text = "Defender: findings detected"
        }
        else {
            $controls.DefenderBadge.Text = "Defender: clean / unavailable"
        }
        $controls.AutoList.ItemsSource = $result.AutoRunTriggers
        $controls.SuspiciousList.ItemsSource = $result.SuspiciousPatterns
        $controls.LogTextBox.Text = ($result.Log + $result.Errors) -join "`r`n"
        $controls.ProgressLabel.Text = "Completed"
        $controls.ProgressBar.Value = 100
    })

    $controls.BrowseButton.Add_Click({
        $dialog = New-Object Microsoft.Win32.OpenFileDialog
        $dialog.Filter = "Office files|*.docm;*.dotm;*.xlsm;*.xlsb;*.xltm;*.xlam;*.xla;*.pptm;*.ppsm;*.ppam;*.potm|All files|*.*"
        if ($dialog.ShowDialog()) {
            $controls.PathTextBox.Text = $dialog.FileName
        }
    })

    $controls.ScanButton.Add_Click({
        $path = $controls.PathTextBox.Text
        if (-not (Test-Path $path -PathType Leaf)) {
            [System.Windows.MessageBox]::Show("Please select a valid macro-enabled Office file.", "Invalid path", [System.Windows.MessageBoxButton]::OK, [System.Windows.MessageBoxImage]::Warning) | Out-Null
            return
        }
        if (-not $worker.IsBusy) {
            $controls.PathTextBox.IsEnabled = $false
            $controls.BrowseButton.IsEnabled = $false
            $controls.ScanButton.IsEnabled = $false
            $controls.ProgressBar.Value = 5
            $controls.ProgressLabel.Text = "Starting scan..."
            $controls.AutoList.ItemsSource = @()
            $controls.SuspiciousList.ItemsSource = @()
            $controls.LogTextBox.Text = ""
            $controls.RiskLevelText.Text = "Scanning..."
            $controls.RiskScoreText.Text = ""
            $controls.TypeText.Text = "Type: -"
            $controls.ModuleText.Text = "Macro modules: -"
            $controls.DefenderBadge.Text = "Defender: pending"
            $worker.RunWorkerAsync($path)
        }
    })

    $controls.DropZone.Add_DragOver({
        param($sender, $event)
        if ($event.Data.GetDataPresent([System.Windows.DataFormats]::FileDrop)) {
            $event.Effects = [System.Windows.DragDropEffects]::Copy
        }
        else {
            $event.Effects = [System.Windows.DragDropEffects]::None
        }
        $event.Handled = $true
    })

    $controls.DropZone.Add_Drop({
        param($sender, $event)
        if ($event.Data.GetDataPresent([System.Windows.DataFormats]::FileDrop)) {
            $files = $event.Data.GetData([System.Windows.DataFormats]::FileDrop)
            if ($files -and $files.Length -gt 0) {
                $controls.PathTextBox.Text = $files[0]
            }
        }
    })

    $window.ShowDialog() | Out-Null
}

try {
    Add-Type -AssemblyName "Microsoft.Office.Interop.Word" -ErrorAction SilentlyContinue | Out-Null
    Add-Type -AssemblyName "Microsoft.Office.Interop.Excel" -ErrorAction SilentlyContinue | Out-Null
    Add-Type -AssemblyName "Microsoft.Office.Interop.PowerPoint" -ErrorAction SilentlyContinue | Out-Null
}
catch { }

if ($Gui) {
    if (-not $isWindows) {
        throw "GUI mode is only supported on Windows."
    }
    if ([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
        Restart-InStaIfNeeded -Path $Path -Gui
        return
    }
    Start-MacroCheckerGui -DefaultPath $Path
}
else {
    if (-not $Path) {
        throw "Please provide -Path or launch the GUI with -Gui."
    }

    $progressHandler = {
        param($percent, $message)
        Write-Progress -Activity "Macro triage" -Status $message -PercentComplete $percent
    }

    try {
        $analysis = Invoke-MacroAnalysis -Path $Path -ProgressCallback $progressHandler
        Show-ConsoleResult -Result $analysis
    }
    catch {
        Write-Error $_
    }
}
