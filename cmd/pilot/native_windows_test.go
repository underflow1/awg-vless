package main

import (
	"archive/zip"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebViewSDKFromDownloadedArchive(t *testing.T) {
	archive, err := zip.OpenReader(filepath.Join("..", "..", "tools", "Microsoft.Web.WebView2.1.0.4370.26.nupkg"))
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	source := filepath.Join(t.TempDir(), "Скачанный комплект", "webview2")
	if err := os.MkdirAll(source, 0700); err != nil {
		t.Fatal(err)
	}
	zone := []byte("[ZoneTransfer]\r\nZoneId=3\r\n")
	for _, sdkFile := range webViewSDKFiles {
		entry := "lib/net462/" + sdkFile.name
		if sdkFile.name == "WebView2Loader.dll" {
			entry = "runtimes/win-x64/native/" + sdkFile.name
		}
		data, err := fs.ReadFile(&archive.Reader, entry)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(source, sdkFile.name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path+":Zone.Identifier", zone, 0600); err != nil {
			t.Fatal(err)
		}
	}
	prelude, _, found := strings.Cut(nativeUI, "Add-Type -TypeDefinition")
	if !found {
		t.Fatal("WebView2 assembly loading prelude is absent")
	}
	load := func(path string) (string, error) {
		cmd, diagnostics := nativeCommand(prelude)
		cmd.Env = append(os.Environ(), "AWG_VLESS_WEBVIEW2="+path)
		err := cmd.Run()
		return diagnostics.String(), err
	}
	if details, err := load(source); err != nil && (!strings.Contains(details, "0x80131515") || strings.Contains(details, "CLIXML")) {
		t.Fatalf("expected the downloaded SDK to produce a readable 0x80131515: %v, %q", err, details)
	}
	staged := t.TempDir()
	if err := copyVerifiedWebViewSDK(source, staged); err != nil {
		t.Fatal(err)
	}
	if details, err := load(staged); err != nil {
		t.Fatalf("cannot load the verified SDK: %v, %q", err, details)
	}
	core := filepath.Join(source, "Microsoft.Web.WebView2.Core.dll")
	if preserved, err := os.ReadFile(core + ":Zone.Identifier"); err != nil || string(preserved) != string(zone) {
		t.Fatalf("the source download metadata changed: %q, %v", preserved, err)
	}
	if err := os.WriteFile(core, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := copyVerifiedWebViewSDK(source, t.TempDir()); err == nil || !strings.Contains(err.Error(), filepath.Base(core)) {
		t.Fatalf("expected modified SDK file to be rejected, got %v", err)
	}
}

func TestNativeBootstrapReportsUTF8(t *testing.T) {
	message := "Ошибка запуска WebView2"
	cmd, diagnostics := nativeCommand("throw '" + message + "'")
	if err := cmd.Run(); err == nil || !strings.Contains(diagnostics.String(), message) || strings.Contains(diagnostics.String(), "CLIXML") {
		t.Fatalf("expected readable Russian diagnostic, got %v, %q", err, diagnostics)
	}
}
