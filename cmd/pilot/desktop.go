//go:build windows || darwin

package main

import (
	"embed"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
)

//go:embed web/index.html web/journal.html web/style.css web/app.js
var desktopAssets embed.FS

type desktopUI struct {
	executable string
	layoutDir  string
	startupMu  sync.Mutex
	startup    atomic.Uint32 // 0 = loading, 1 = off, 2 = on, 3 = unavailable
}

func (ui *desktopUI) serveStartup(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var request struct{ Enabled bool }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 128)).Decode(&request) != nil {
			http.Error(w, "неверный запрос", http.StatusBadRequest)
			return
		}
		mode := "off"
		if request.Enabled {
			mode = "on"
		}
		if err := ui.updateStartup(r.Context(), mode); err != nil {
			http.Error(w, "Не удалось изменить автозапуск.", http.StatusInternalServerError)
			return
		}
	} else if r.Method != http.MethodGet {
		http.NotFound(w, r)
		return
	}
	value := ui.startup.Load()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct{ Enabled, Known, Unavailable bool }{value == 2, value == 1 || value == 2, value == 3})
}

func (ui *desktopUI) serveLayout(w http.ResponseWriter, r *http.Request) {
	path := filepath.Join(ui.layoutDir, "web-layout.json")
	if r.Method == http.MethodGet {
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			data, err = os.ReadFile(filepath.Join(ui.layoutDir, "layout.json"))
		}
		if err != nil || len(data) > 4096 || !json.Valid(data) {
			data = []byte("{}")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
		return
	}
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil || !json.Valid(data) {
		http.Error(w, "неверный размер или формат", http.StatusBadRequest)
		return
	}
	if err := ui.saveLayout(path, data); err != nil {
		http.Error(w, "Не удалось сохранить настройки интерфейса.", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (ui *desktopUI) saveLayout(path string, data []byte) error {
	if err := os.MkdirAll(ui.layoutDir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(ui.layoutDir, "web-layout-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return replaceFile(f.Name(), path)
}

func serveDesktopAsset(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodGet {
		http.NotFound(w, r)
		return
	}
	file, contentType := "index.html", "text/html; charset=utf-8"
	switch name {
	case "journal":
		file = "journal.html"
	case "style.css":
		file, contentType = name, "text/css; charset=utf-8"
	case "app.js":
		file, contentType = name, "text/javascript; charset=utf-8"
	}
	data, err := desktopAssets.ReadFile("web/" + file)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	_, _ = w.Write(data)
}
