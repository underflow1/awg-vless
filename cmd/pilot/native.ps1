$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$sdk = $env:AWG_VLESS_WEBVIEW2
$env:PATH = "$sdk;$env:PATH"
foreach ($name in @('Microsoft.Web.WebView2.Core.dll', 'Microsoft.Web.WebView2.WinForms.dll')) {
    $null = [Reflection.Assembly]::LoadFrom((Join-Path $sdk $name))
}
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class AwgWindow {
    [DllImport("user32.dll")] static extern bool ReleaseCapture();
    [DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
    public static void Drag(IntPtr window) {
        ReleaseCapture();
        SendMessage(window, 0xA1, new IntPtr(2), IntPtr.Zero);
    }
}
'@

$uiUrl = $env:AWG_VLESS_UI_URL
$journalUrl = [Uri]::new([Uri]$uiUrl, 'journal').AbsoluteUri
$localData = [Environment]::GetFolderPath('LocalApplicationData')
if ($env:LOCALAPPDATA) { $localData = $env:LOCALAPPDATA }
$appName = 'AWG + VLESS'
$appFolder = 'AWG-VLESS'
if ($env:AWG_VLESS_PROXY_CLIENT -eq 'true') {
    $appName = 'Xray Proxy'
    $appFolder = 'Xray-Proxy'
}
$stateRoot = Join-Path $localData $appFolder
$windowFile = Join-Path $stateRoot 'window.json'
$windowSettings = $null
foreach ($candidate in @($windowFile, (Join-Path $stateRoot 'layout.json'))) {
    try {
        $windowSettings = Get-Content -LiteralPath $candidate -Raw -ErrorAction Stop | ConvertFrom-Json
        break
    } catch {}
}
$screen = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
$width = if ($windowSettings.Width) { [int]$windowSettings.Width } else { 420 }
$height = if ($windowSettings.Height) { [int]$windowSettings.Height } else { 770 }

$form = [System.Windows.Forms.Form]::new()
$form.Text = $appName
$form.Icon = [System.Drawing.SystemIcons]::Shield
$form.FormBorderStyle = 'None'
if ($appFolder -eq 'Xray-Proxy') { $form.FormBorderStyle = 'Sizable' }
$form.AutoScaleMode = 'Dpi'
$form.StartPosition = 'CenterScreen'
$form.BackColor = [System.Drawing.Color]::FromArgb(245, 246, 248)
$form.MinimumSize = [System.Drawing.Size]::new(350, 560)
$form.ClientSize = [System.Drawing.Size]::new([Math]::Min($screen.Width, $width), [Math]::Min($screen.Height, $height))
$form.Opacity = if ($env:AWG_VLESS_START_HIDDEN -eq 'true') { 0 } else { 1 }
$form.ShowInTaskbar = $env:AWG_VLESS_START_HIDDEN -ne 'true'

$web = [Microsoft.Web.WebView2.WinForms.WebView2]::new()
$web.Dock = 'Fill'
$web.DefaultBackgroundColor = $form.BackColor
$form.Controls.Add($web)

$context = [System.Windows.Forms.ApplicationContext]::new($form)
$tray = [System.Windows.Forms.NotifyIcon]::new()
$tray.Icon = $form.Icon
$tray.Text = $appName
$menu = [System.Windows.Forms.ContextMenuStrip]::new()
$openItem = $menu.Items.Add('Открыть окно')
$toggleItem = $menu.Items.Add('Подключить VPN')
$toggleItem.Enabled = $false
if ($appFolder -eq 'Xray-Proxy') { $toggleItem.Visible = $false }
$null = $menu.Items.Add([System.Windows.Forms.ToolStripSeparator]::new())
$quitItem = $menu.Items.Add('Выход')
$tray.ContextMenuStrip = $menu

$script:quitting = $false
$script:failed = $false
$script:initialized = $false
$script:showRequested = $env:AWG_VLESS_START_HIDDEN -ne 'true'
$script:saveAfter = [DateTime]::MaxValue
$script:quitAfter = [DateTime]::MaxValue
$script:journal = $null
$script:journalWeb = $null
$script:journalInit = $null

function Save-Window {
    if ($form.WindowState -ne 'Normal') { return }
    $null = [IO.Directory]::CreateDirectory($stateRoot)
    $tmp = $windowFile + '.tmp'
    $dims = @{ Width = $form.ClientSize.Width; Height = $form.ClientSize.Height }
    [IO.File]::WriteAllText($tmp, (ConvertTo-Json -InputObject $dims -Compress))
    if ([IO.File]::Exists($windowFile)) { [IO.File]::Replace($tmp, $windowFile, [NullString]::Value) }
    else { [IO.File]::Move($tmp, $windowFile) }
}

function Show-Main {
    $script:showRequested = $true
    if (-not $script:initialized) { return }
    $form.ShowInTaskbar = $true
    if ($form.WindowState -eq 'Minimized') { $form.WindowState = 'Normal' }
    $form.Show()
    $form.Activate()
}

function Quit-App {
    $script:quitting = $true
    if ($null -ne $script:journal) { $script:journal.Close() }
    $form.Close()
    $context.ExitThread()
}

function Request-Quit {
    if (-not $script:initialized) { Quit-App; return }
    if ($script:quitAfter -ne [DateTime]::MaxValue) { return }
    $form.Hide()
    $script:quitAfter = [DateTime]::UtcNow.AddSeconds(32)
    $null = $web.CoreWebView2.ExecuteScriptAsync('window.awgBeforeExit?.()')
}

function Set-WebViewAccess($Core, [string]$Page) {
    $Core.Settings.AreDevToolsEnabled = $false
    $Core.Settings.AreDefaultContextMenusEnabled = $false
    $Core.Settings.AreBrowserAcceleratorKeysEnabled = $false
    $Core.Settings.IsStatusBarEnabled = $false
    $Core.add_NavigationStarting({ param($sender, $e)
        if ($e.Uri -cne $Page) { $e.Cancel = $true }
    }.GetNewClosure())
    $Core.add_NewWindowRequested({ param($sender, $e) $e.Handled = $true })
}

function Show-Journal {
    if ($null -ne $script:journal) { $script:journal.Activate(); return }
    $journal = [System.Windows.Forms.Form]::new()
    $journal.Text = 'Журнал подключения'
    $journal.Icon = $form.Icon
    $journal.StartPosition = 'CenterParent'
    $journal.MinimumSize = [System.Drawing.Size]::new(320, 220)
    $journal.ClientSize = [System.Drawing.Size]::new(560, 390)
    $journal.BackColor = $form.BackColor
    $journal.Opacity = 0
    $journalWeb = [Microsoft.Web.WebView2.WinForms.WebView2]::new()
    $journalWeb.Dock = 'Fill'
    $journal.Controls.Add($journalWeb)
    $script:journal = $journal
    $script:journalWeb = $journalWeb
    $journal.add_FormClosed({
        $script:journal = $null
        $script:journalWeb = $null
        $script:journalInit = $null
    })
    $journal.Show($form)
    $script:journalInit = $journalWeb.EnsureCoreWebView2Async($script:environment)
}

$form.add_FormClosing({ param($sender, $e)
    if (-not $script:quitting -and $e.CloseReason -eq 'UserClosing') {
        $e.Cancel = $true
        $form.Hide()
        return
    }
    if ($script:initialized) { try { Save-Window } catch {} }
})
$form.add_Resize({ if ($script:initialized -and $form.WindowState -eq 'Normal') { $script:saveAfter = [DateTime]::UtcNow.AddMilliseconds(400) } })
$openItem.add_Click({ Show-Main })
$tray.add_MouseClick({ param($sender, $e) if ($e.Button -eq 'Left') { Show-Main } })
$quitItem.add_Click({ Request-Quit })
$toggleItem.add_Click({
    if ($script:initialized) { $null = $web.CoreWebView2.ExecuteScriptAsync('window.awgToggleTunnel?.()') }
})

$runtime = [Microsoft.Web.WebView2.Core.CoreWebView2Environment]::GetAvailableBrowserVersionString()
if (-not $runtime) { throw 'Среда выполнения Microsoft Edge WebView2 не установлена.' }
$envTask = [Microsoft.Web.WebView2.Core.CoreWebView2Environment]::CreateAsync([NullString]::Value, (Join-Path $stateRoot 'webview'), $null)
$script:environment = $null
$script:initializeTask = $null
$timer = [System.Windows.Forms.Timer]::new()
$timer.Interval = 50
$timer.add_Tick({
    try {
        if ($null -eq $script:environment -and $envTask.IsCompleted) {
            $script:environment = $envTask.GetAwaiter().GetResult()
            $script:initializeTask = $web.EnsureCoreWebView2Async($script:environment)
        }
        if ($null -ne $script:initializeTask -and $script:initializeTask.IsCompleted) {
            $script:initializeTask.GetAwaiter().GetResult()
            $script:initializeTask = $null
            Set-WebViewAccess $web.CoreWebView2 $uiUrl
            $web.CoreWebView2.add_NavigationCompleted({ param($sender, $e)
                if (-not $e.IsSuccess) {
                    [Console]::Error.WriteLine('Не удалось загрузить интерфейс WebView2: ' + $e.WebErrorStatus)
                    $script:failed = $true
                    Quit-App
                    return
                }
                if ($script:initialized) { return }
                $script:initialized = $true
                if ($script:showRequested) { Show-Main } else { $form.Hide() }
                $form.Opacity = 1
                $tray.Visible = $true
            })
            $web.CoreWebView2.add_WebMessageReceived({ param($sender, $e)
                if ($e.Source -cne $uiUrl) { return }
                try {
                    $message = ConvertFrom-Json -InputObject $e.WebMessageAsJson
                    switch ($message.type) {
                        'window-drag' { if ($form.WindowState -eq 'Normal') { [AwgWindow]::Drag($form.Handle) } }
                        'window-hide' { $form.Hide() }
                        'window-minimize' { $form.WindowState = 'Minimized' }
                        'window-maximize' {
                            $form.MaximizedBounds = [System.Windows.Forms.Screen]::FromControl($form).WorkingArea
                            $form.WindowState = if ($form.WindowState -eq 'Maximized') { 'Normal' } else { 'Maximized' }
                        }
                        'window-size' {
                            if ($form.WindowState -eq 'Normal') {
                                $area = [System.Windows.Forms.Screen]::FromControl($form).WorkingArea
                                $w = [Math]::Max($form.MinimumSize.Width, [Math]::Min($area.Width, [int]$message.width))
                                $h = [Math]::Max($form.MinimumSize.Height, [Math]::Min($area.Height, [int]$message.height))
                                $form.ClientSize = [System.Drawing.Size]::new($w, $h)
                            }
                        }
                        'journal' { Show-Journal }
                        'exit-ready' { if ($script:quitAfter -ne [DateTime]::MaxValue) { Quit-App } }
                        'tray' {
                            $toggleItem.Enabled = [bool]$message.enabled
                            $toggleItem.Text = if ($message.vpn) { 'Отключить VPN' } else { 'Подключить VPN' }
                            $tray.Text = if ($message.connected) { 'AWG + VLESS · VPN подключён' } elseif ($message.vpn) { 'AWG + VLESS · подключение' } else { 'AWG + VLESS' }
                        }
                    }
                } catch { [Console]::Error.WriteLine($_.Exception.Message) }
            })
            $web.CoreWebView2.Navigate($uiUrl)
        }
        if ($null -ne $script:journalInit -and $script:journalInit.IsCompleted) {
            try {
                $script:journalInit.GetAwaiter().GetResult()
                $script:journalInit = $null
                Set-WebViewAccess $script:journalWeb.CoreWebView2 $journalUrl
                $script:journalWeb.CoreWebView2.add_NavigationCompleted({
                    param($sender, $e)
                    if ($null -ne $script:journal -and $e.IsSuccess) { $script:journal.Opacity = 1 }
                    elseif ($null -ne $script:journal) { $script:journal.Close() }
                })
                $script:journalWeb.CoreWebView2.Navigate($journalUrl)
            } catch {
                if ($null -ne $script:journal) { $script:journal.Close() }
                [void][System.Windows.Forms.MessageBox]::Show($form, 'Не удалось открыть журнал подключения.', 'AWG + VLESS')
            }
        }
        if ([DateTime]::UtcNow -ge $script:saveAfter) {
            $script:saveAfter = [DateTime]::MaxValue
            try { Save-Window } catch {}
        }
        if ([DateTime]::UtcNow -ge $script:quitAfter) { Quit-App }
    } catch {
        [Console]::Error.WriteLine($_.Exception.Message)
        $script:failed = $true
        Quit-App
    }
})

try {
    $form.Show()
    $timer.Start()
    [System.Windows.Forms.Application]::Run($context)
} finally {
    $timer.Dispose()
    $tray.Visible = $false
    $tray.Dispose()
    $menu.Dispose()
    $form.Dispose()
    $context.Dispose()
}
if ($script:failed) { exit 1 }
