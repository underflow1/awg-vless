//go:build windows && xrayproxy

package main

import (
	"errors"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

const internetPerConnectionOption = 75

var (
	wininet             = windows.NewLazySystemDLL("wininet.dll")
	queryInternetOption = wininet.NewProc("InternetQueryOptionW")
	setInternetOption   = wininet.NewProc("InternetSetOptionW")
	freeInternetString  = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalFree")
)

type internetOption struct {
	id    uint32
	value uint64
}

type internetOptionList struct {
	size       uint32
	connection *uint16
	count      uint32
	failed     uint32
	options    *internetOption
}

type windowsProxy struct {
	Flags  uint32
	Server string
	Bypass string
}

type proxyRestore struct {
	Before  windowsProxy
	Applied windowsProxy
}

func readWindowsProxy() (windowsProxy, error) {
	options := [...]internetOption{{id: 1}, {id: 2}, {id: 3}}
	list := internetOptionList{count: uint32(len(options)), options: &options[0]}
	list.size = uint32(unsafe.Sizeof(list))
	size := list.size
	ok, _, err := queryInternetOption.Call(0, internetPerConnectionOption, uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&size)))
	var state windowsProxy
	values := []*string{&state.Server, &state.Bypass}
	for i, dest := range values {
		if ptr := *(**uint16)(unsafe.Pointer(&options[i+1].value)); ptr != nil {
			*dest = windows.UTF16PtrToString(ptr)
			freeInternetString.Call(uintptr(unsafe.Pointer(ptr)))
		}
	}
	if ok == 0 {
		return windowsProxy{}, err
	}
	state.Flags = uint32(options[0].value)
	return state, nil
}

func setWindowsProxy(state windowsProxy) error {
	server, err := windows.UTF16PtrFromString(state.Server)
	if err != nil {
		return err
	}
	bypass, err := windows.UTF16PtrFromString(state.Bypass)
	if err != nil {
		return err
	}
	options := [...]internetOption{{id: 1, value: uint64(state.Flags)}, {id: 2, value: uint64(uintptr(unsafe.Pointer(server)))}, {id: 3, value: uint64(uintptr(unsafe.Pointer(bypass)))}}
	list := internetOptionList{count: uint32(len(options)), options: &options[0]}
	list.size = uint32(unsafe.Sizeof(list))
	ok, _, err := setInternetOption.Call(0, internetPerConnectionOption, uintptr(unsafe.Pointer(&list)), uintptr(list.size))
	runtime.KeepAlive(server)
	runtime.KeepAlive(bypass)
	if ok == 0 {
		return err
	}
	setInternetOption.Call(0, 39, 0, 0) // SETTINGS_CHANGED
	setInternetOption.Call(0, 37, 0, 0) // REFRESH
	return nil
}

func restoreWindowsProxy(path string) error {
	var journal proxyRestore
	if err := readProxyData(path, &journal); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	current, err := readWindowsProxy()
	if err != nil {
		return err
	}
	if current.Server == journal.Applied.Server && current.Flags&2 != 0 {
		if current == journal.Applied {
			current = journal.Before
		} else {
			// Preserve settings changed externally while removing our own endpoint.
			current.Server = journal.Before.Server
			current.Flags = (current.Flags &^ 2) | (journal.Before.Flags & 2)
		}
		if err := setWindowsProxy(current); err != nil {
			return err
		}
	}
	return os.Remove(path)
}

func enableWindowsProxy(path, address string) error {
	before, err := readWindowsProxy()
	if err != nil {
		return err
	}
	applied := windowsProxy{Flags: 3, Server: address}
	if err := saveSettings(path, proxyRestore{Before: before, Applied: applied}); err != nil {
		return err
	}
	if err := setWindowsProxy(applied); err != nil {
		return errors.Join(err, restoreWindowsProxy(path))
	}
	return nil
}
