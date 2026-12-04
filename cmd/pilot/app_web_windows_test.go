package main

import (
	"bytes"
	"io"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBrowserFrontendServesStatusAndQuits(t *testing.T) {
	dir := t.TempDir()
	m := &manager{settings: Settings{Selected: -1}, file: filepath.Join(dir, "settings")}
	ui := &desktopUI{layoutDir: dir}
	address := make(chan string, 1)
	done := make(chan struct{})
	notices := make(chan string, 1)
	go func() {
		defer close(done)
		runApp(m, ui, func(url string) (*exec.Cmd, *bytes.Buffer, error) {
			address <- url
			return nil, nil, nil
		}, func(message string) { notices <- message })
	}()

	var url string
	select {
	case url = <-address:
	case message := <-notices:
		t.Fatal(message)
	case <-time.After(5 * time.Second):
		t.Fatal("frontend did not receive an address")
	}
	client := &http.Client{Timeout: 5 * time.Second}
	base := strings.TrimSuffix(url, "ui")
	request := func(method, url, body string, controlled bool) (int, []byte, error) {
		req, err := http.NewRequest(method, url, strings.NewReader(body))
		if err != nil {
			return 0, nil, err
		}
		if controlled {
			req.Header.Set("X-AWG-Control", "1")
		}
		res, err := client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		return res.StatusCode, data, err
	}
	defer func() {
		_, _, _ = request(http.MethodPost, base+"api", `{"Action":"quit"}`, true)
		select {
		case <-done:
		case <-time.After(6 * time.Second):
			t.Error("backend did not stop after quit")
		}
	}()
	status, data, err := request(http.MethodGet, url, "", false)
	if err != nil || status != http.StatusOK || !bytes.Contains(data, []byte("browser-quit")) {
		t.Fatalf("frontend page failed: status=%d, error=%v", status, err)
	}
	status, _, err = request(http.MethodGet, base+"api", "", false)
	if err != nil || status != http.StatusNotFound {
		t.Fatalf("API accepted request without control header: status=%d, error=%v", status, err)
	}
	status, data, err = request(http.MethodGet, base+"api", "", true)
	if err != nil || status != http.StatusOK || !bytes.Contains(data, []byte(`"VPN":false`)) {
		t.Fatalf("status API failed: status=%d, data=%s, error=%v", status, data, err)
	}
	status, _, err = request(http.MethodPost, base+"api", `{"Action":"quit"}`, true)
	if err != nil || status != http.StatusNoContent {
		t.Fatalf("quit API failed: status=%d, error=%v", status, err)
	}
}
