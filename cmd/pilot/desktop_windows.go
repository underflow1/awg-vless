package main

import (
	"context"
	"golang.org/x/sys/windows"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

const startupScript = `
$ErrorActionPreference = 'Stop'
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $name = 'AWG-VLESS-' + $identity.User.Value
    $mode = $env:AWG_VLESS_STARTUP_MODE
    if ($mode -eq 'on') {
        $action = New-ScheduledTaskAction -Execute $env:AWG_VLESS_STARTUP_EXE -Argument '--tray'
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User $identity.Name
        $principal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
        $null = Register-ScheduledTask -TaskName $name -TaskPath '\' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force
        [Console]::WriteLine('on')
    } else {
        $task = Get-ScheduledTask -TaskPath '\' | Where-Object TaskName -eq $name
        if ($mode -eq 'off' -and $null -ne $task) {
            Unregister-ScheduledTask -TaskName $name -TaskPath '\' -Confirm:$false
            $task = $null
        }
        if ($null -eq $task) { [Console]::WriteLine('off') }
        else { [Console]::WriteLine('on') }
    }
} finally { $identity.Dispose() }
`

func (ui *desktopUI) updateStartup(ctx context.Context, mode string) error {
	ui.startupMu.Lock()
	defer ui.startupMu.Unlock()
	if mode == "read" && ui.startup.Load() != 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, systemPowerShell(), "-NoProfile", "-NonInteractive", "-EncodedCommand", encodedPowerShell(startupScript))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	cmd.Env = append(os.Environ(), "AWG_VLESS_STARTUP_MODE="+mode, "AWG_VLESS_STARTUP_EXE="+ui.executable)
	output, err := cmd.Output()
	if err != nil {
		if mode == "read" {
			ui.startup.Store(3)
		}
		return err
	}
	if strings.TrimSpace(string(output)) == "on" {
		ui.startup.Store(2)
	} else {
		ui.startup.Store(1)
	}
	return nil
}
