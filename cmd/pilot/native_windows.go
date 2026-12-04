package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

//go:embed native.ps1
var nativeUI string

// These are the x64 SDK files from the package pinned in build.ps1.
var webViewSDKFiles = []struct {
	name string
	size int64
	hash string
}{
	{"Microsoft.Web.WebView2.Core.dll", 703328, "43319abb99f77a74cc7e05c987e8e3dc9029bfd95bb2bbb9eef61c4976998313"},
	{"Microsoft.Web.WebView2.WinForms.dll", 38752, "ad7fa76950f997368c17e8cc83cbaa2e75f8f9b4e66ad793ced7db82cb66caec"},
	{"WebView2Loader.dll", 195424, "37996d81f0f3a13e93549f74f722fce25d70b00e93e4a470c34b75d7231bfd1d"},
}

func copyVerifiedWebViewSDK(source, destination string) error {
	for _, sdkFile := range webViewSDKFiles {
		file, err := os.Open(filepath.Join(source, sdkFile.name))
		if err != nil {
			return fmt.Errorf("чтение %s: %w", sdkFile.name, err)
		}
		data, err := io.ReadAll(io.LimitReader(file, sdkFile.size+1))
		_ = file.Close()
		if err != nil {
			return fmt.Errorf("чтение %s: %w", sdkFile.name, err)
		}
		if int64(len(data)) != sdkFile.size || fmt.Sprintf("%x", sha256.Sum256(data)) != sdkFile.hash {
			return fmt.Errorf("файл %s не совпадает с версией из комплекта AWG + VLESS", sdkFile.name)
		}
		if err := os.WriteFile(filepath.Join(destination, sdkFile.name), data, 0600); err != nil {
			return fmt.Errorf("подготовка %s: %w", sdkFile.name, err)
		}
	}
	return nil
}

func prepareWebViewSDK(appPath string) (string, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", err
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	dir := filepath.Join(base, "AWG-VLESS-WebView2-"+hex.EncodeToString(random[:]))
	path, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return "", err
	}
	// The elevated UI loads DLLs from this directory. Only admins and SYSTEM can modify it.
	descriptor, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;RC;;;OW)")
	if err != nil {
		return "", err
	}
	attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	if err := windows.CreateDirectory(path, &attributes); err != nil {
		return "", fmt.Errorf("создание временной папки WebView2: %w", err)
	}
	if err := copyVerifiedWebViewSDK(filepath.Join(filepath.Dir(appPath), "webview2"), dir); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

func notifyWindows(message string) {
	text, _ := windows.UTF16PtrFromString(message)
	title, _ := windows.UTF16PtrFromString("AWG + VLESS")
	_, _ = windows.MessageBox(0, text, title, windows.MB_OK|windows.MB_ICONERROR)
}

func encodedPowerShell(script string) string {
	wide := utf16.Encode([]rune(script))
	encoded := make([]byte, len(wide)*2)
	for i, unit := range wide {
		encoded[i*2] = byte(unit)
		encoded[i*2+1] = byte(unit >> 8)
	}
	return base64.StdEncoding.EncodeToString(encoded)
}

func systemPowerShell() string {
	return filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
}

const nativeBootstrap = `
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$stderr = [IO.StreamWriter]::new([Console]::OpenStandardError(), [Text.UTF8Encoding]::new($false))
$stderr.AutoFlush = $true
[Console]::SetError($stderr)
try {
    $source = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadToEnd()))
    & ([ScriptBlock]::Create($source))
} catch {
    $failure = $_.Exception.GetBaseException()
    [Console]::Error.WriteLine(('0x{0:X8}: {1}' -f $failure.HResult, $failure.Message))
    exit 1
}
`

func nativeCommand(script string) (*exec.Cmd, *bytes.Buffer) {
	cmd := exec.Command(systemPowerShell(), "-NoProfile", "-NonInteractive", "-STA", "-OutputFormat", "Text", "-EncodedCommand", encodedPowerShell(nativeBootstrap))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	cmd.Stdin = strings.NewReader(base64.StdEncoding.EncodeToString([]byte(script)))
	diagnostic := &bytes.Buffer{}
	cmd.Stderr = diagnostic
	return cmd, diagnostic
}

func launchNative(address, appPath, sdkPath string, tray, proxyClient bool) (*exec.Cmd, *bytes.Buffer, error) {
	cmd, diagnostic := nativeCommand(nativeUI)
	cmd.Dir = sdkPath
	cmd.Env = append(os.Environ(), "AWG_VLESS_UI_URL="+address, "AWG_VLESS_EXE="+appPath, "AWG_VLESS_WEBVIEW2="+sdkPath, "AWG_VLESS_START_HIDDEN="+fmt.Sprint(tray), "AWG_VLESS_PROXY_CLIENT="+fmt.Sprint(proxyClient))
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	return cmd, diagnostic, nil
}
