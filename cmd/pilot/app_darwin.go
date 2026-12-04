package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

const terminationSignal = syscall.SIGTERM

func macAlert(message string) {
	_ = exec.Command("/usr/bin/osascript", "-e", `on run argv
	display alert "AWG + VLESS" message (item 1 of argv) as critical
end run`, message).Run()
}

func main() {
	executable, err := os.Executable()
	if err != nil {
		macAlert(err.Error())
		return
	}
	if os.Geteuid() != 0 {
		cmd := exec.Command("/usr/bin/osascript", "-e", `on run argv
	set appPath to quoted form of (item 1 of argv)
	set appUser to quoted form of (item 2 of argv)
	do shell script appPath & " --backend " & appUser with administrator privileges
end run`, executable, strconv.Itoa(os.Getuid()))
		if output, err := cmd.CombinedOutput(); err != nil && !bytes.Contains(output, []byte("(-128)")) {
			macAlert(string(output))
		}
		return
	}
	if len(os.Args) != 3 || os.Args[1] != "--backend" {
		return
	}
	uid, err := strconv.Atoi(os.Args[2])
	if err != nil || uid <= 0 {
		return
	}
	if err := runMacBackend(executable, uid); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runMacBackend(executable string, uid int) error {
	base := filepath.Join("/var/root/Library/Application Support/AWG-VLESS", strconv.Itoa(uid))
	if err := os.MkdirAll(base, 0700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(base, "instance.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("AWG + VLESS уже запущен: %w", err)
	}
	file := filepath.Join(base, "settings.json")
	settings, err := readSettings(file)
	if err != nil {
		return err
	}
	manager := &manager{settings: settings, file: file, xrayPath: filepath.Join(filepath.Dir(executable), "xray")}
	ui := &desktopUI{layoutDir: base}
	var appError string
	runApp(manager, ui, func(address string) (*exec.Cmd, *bytes.Buffer, error) {
		cmd := exec.Command("/bin/launchctl", "asuser", strconv.Itoa(uid), "/usr/bin/sudo", "-n", "-u", "#"+strconv.Itoa(uid), "/usr/bin/osascript")
		configureChild(cmd)
		cmd.Stdin = bytes.NewBufferString("open location " + strconv.Quote(address) + "\n")
		output, err := cmd.CombinedOutput()
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %s", err, output)
		}
		return nil, nil, nil
	}, func(message string) { appError = message })
	if appError != "" {
		return fmt.Errorf("%s", appError)
	}
	return nil
}

func (ui *desktopUI) updateStartup(_ context.Context, mode string) error {
	ui.startup.Store(3)
	if mode != "read" {
		return fmt.Errorf("автозапуск недоступен на macOS")
	}
	return nil
}
