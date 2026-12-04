//go:build !xrayproxy

package main

import (
	"bytes"
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"

	"awg-vless/internal/wfp"
)

func main() {
	startHidden := len(os.Args) == 2 && os.Args[1] == "--tray"
	restoreInternet := len(os.Args) == 2 && os.Args[1] == "--disable-kill-switch"
	token := windows.GetCurrentProcessToken()
	if !token.IsElevated() {
		exe, err := os.Executable()
		if err == nil {
			verb, _ := windows.UTF16PtrFromString("runas")
			target, _ := windows.UTF16PtrFromString(exe)
			var args *uint16
			if startHidden {
				args, _ = windows.UTF16PtrFromString("--tray")
			} else if restoreInternet {
				args, _ = windows.UTF16PtrFromString("--disable-kill-switch")
			}
			err = windows.ShellExecute(0, verb, target, args, nil, windows.SW_SHOWNORMAL)
		}
		if err != nil {
			notifyWindows("Не удалось запустить от администратора: " + err.Error())
		}
		return
	}
	mutexName, _ := windows.UTF16PtrFromString("Local\\AWG-VLESS-Application")
	mutex, mutexErr := windows.CreateMutex(nil, false, mutexName)
	if mutex != 0 {
		defer windows.CloseHandle(mutex)
	}
	if errors.Is(mutexErr, windows.ERROR_ALREADY_EXISTS) {
		notifyWindows("AWG + VLESS уже запущен. Откройте окно через иконку в трее.")
		return
	}
	if mutexErr != nil {
		notifyWindows("Не удалось запустить приложение: " + mutexErr.Error())
		return
	}
	if restoreInternet {
		if err := wfp.Disable(); err != nil {
			notifyWindows("Не удалось снять блокировку интернета: " + err.Error())
		}
		return
	}
	executable, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return
	}
	base, err := os.UserConfigDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return
	}
	file := filepath.Join(base, "AWG-VLESS", "settings.dpapi")
	s, err := readSettings(file)
	if err != nil {
		notifyWindows("Не удалось прочитать настройки: " + err.Error())
		return
	}
	sdkPath, err := prepareWebViewSDK(executable)
	if err != nil {
		notifyWindows("Не удалось подготовить WebView2: " + err.Error())
		return
	}
	defer os.RemoveAll(sdkPath)
	m := &manager{settings: s, file: file, xrayPath: filepath.Join(filepath.Dir(executable), "xray.exe")}
	guard, err := newWindowsKillSwitch(m.xrayPath, func() ([]netip.Prefix, error) {
		if m.settings.Selected < 0 || m.settings.Selected >= len(m.settings.Profiles) {
			return nil, errors.New("выберите профиль AmneziaWG")
		}
		cfg, err := parseProfile(m.settings.Profiles[m.settings.Selected].Text)
		return cfg.Routes, err
	}, m.transportEndpoints)
	if err != nil {
		notifyWindows("Не удалось проверить kill switch Windows: " + err.Error())
		return
	}
	m.killSwitch = guard
	if guard.Active() {
		if err := guard.Enable(nil); err != nil {
			m.event("Kill switch: сохранены прежние фильтры Windows: %v", err)
		}
		m.settings.KillSwitch = true
		m.notice = "После сбоя сохранена блокировка интернета. Подключите AmneziaWG или снимите галочку kill switch."
		m.event("%s", m.notice)
	}
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		local = base
	}
	ui := &desktopUI{executable: executable, layoutDir: filepath.Join(local, "AWG-VLESS")}
	runApp(m, ui, func(address string) (*exec.Cmd, *bytes.Buffer, error) {
		return launchNative(address, executable, sdkPath, startHidden, false)
	}, notifyWindows)
}
