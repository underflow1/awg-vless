// Package wfp installs an AWG-specific, static Windows Filtering Platform policy.
// Static objects survive a client crash, but not a Windows restart. Updates and
// removal are transactional, so reconnecting never creates an unfiltered gap.
package wfp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var providerKey = windows.GUID{Data1: 0xd275af4b, Data2: 0xc768, Data3: 0x4ab3, Data4: [8]byte{0x97, 0x8e, 0xe9, 0x55, 0xbb, 0x67, 0x29, 0x35}}
var sublayerKey = windows.GUID{Data1: 0xa2c9fabc, Data2: 0x03bd, Data3: 0x4de6, Data4: [8]byte{0xb3, 0xdf, 0xdc, 0xe3, 0xc6, 0xa1, 0x9c, 0x86}}
var dll = windows.NewLazySystemDLL("fwpuclnt.dll")

//go:uintptrescapes
func call(name string, args ...uintptr) error {
	code, _, _ := dll.NewProc(name).Call(args...)
	if code != 0 {
		return fmt.Errorf("%s: %w", name, syscall.Errno(code))
	}
	return nil
}

func open() (uintptr, error) {
	var engine uintptr
	// Do not use FWPM_SESSION_FLAG_DYNAMIC: a crash must not remove filters.
	session := wtFwpmSession0{displayData: display("control session"), txnWaitTimeoutInMSec: 5000}
	err := call("FwpmEngineOpen0", 0, uintptr(cRPC_C_AUTHN_WINNT), 0, uintptr(unsafe.Pointer(&session)), uintptr(unsafe.Pointer(&engine)))
	return engine, err
}

func release(pointer unsafe.Pointer) { _, _, _ = dll.NewProc("FwpmFreeMemory0").Call(uintptr(pointer)) }

func exists(engine uintptr) (bool, error) {
	var sublayer *wtFwpmSublayer0
	err := call("FwpmSubLayerGetByKey0", engine, uintptr(unsafe.Pointer(&sublayerKey)), uintptr(unsafe.Pointer(&sublayer)))
	if errors.Is(err, syscall.Errno(windows.FWP_E_SUBLAYER_NOT_FOUND)) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	release(unsafe.Pointer(&sublayer))
	return true, nil
}

func Active() (bool, error) {
	engine, err := open()
	if err != nil {
		return false, err
	}
	defer call("FwpmEngineClose0", engine)
	return exists(engine)
}

func transaction(operation func(uintptr) error) error {
	engine, err := open()
	if err != nil {
		return err
	}
	defer call("FwpmEngineClose0", engine)
	if err = call("FwpmTransactionBegin0", engine, 0); err != nil {
		return err
	}
	defer call("FwpmTransactionAbort0", engine)
	if err = operation(engine); err != nil {
		return err
	}
	return call("FwpmTransactionCommit0", engine)
}

func display(name string) wtFwpmDisplayData0 {
	text, _ := windows.UTF16PtrFromString("AWG + VLESS: " + name)
	return wtFwpmDisplayData0{name: text}
}

func register(engine uintptr) error {
	provider := wtFwpmProvider0{providerKey: providerKey, displayData: display("kill switch")}
	err := call("FwpmProviderAdd0", engine, uintptr(unsafe.Pointer(&provider)), 0)
	if err != nil && !errors.Is(err, syscall.Errno(windows.FWP_E_ALREADY_EXISTS)) {
		return err
	}
	sublayer := wtFwpmSublayer0{subLayerKey: sublayerKey, displayData: display("kill switch"), providerKey: &providerKey, weight: 0xffff}
	err = call("FwpmSubLayerAdd0", engine, uintptr(unsafe.Pointer(&sublayer)), 0)
	if errors.Is(err, syscall.Errno(windows.FWP_E_ALREADY_EXISTS)) {
		return nil
	}
	return err
}

func removeFilters(engine uintptr) error {
	var enumeration uintptr
	if err := call("FwpmFilterCreateEnumHandle0", engine, 0, uintptr(unsafe.Pointer(&enumeration))); err != nil {
		return err
	}
	defer call("FwpmFilterDestroyEnumHandle0", engine, enumeration)
	var keys []windows.GUID
	for {
		var entries **wtFwpmFilter0
		var count uint32
		if err := call("FwpmFilterEnum0", engine, enumeration, 256, uintptr(unsafe.Pointer(&entries)), uintptr(unsafe.Pointer(&count))); err != nil {
			return err
		}
		for _, entry := range unsafe.Slice(entries, count) {
			if entry.subLayerKey == sublayerKey && entry.providerKey != nil && *entry.providerKey == providerKey {
				keys = append(keys, entry.filterKey)
			}
		}
		if entries != nil {
			release(unsafe.Pointer(&entries))
		}
		if count < 256 {
			break
		}
	}
	for _, key := range keys {
		if err := call("FwpmFilterDeleteByKey0", engine, uintptr(unsafe.Pointer(&key))); err != nil {
			return err
		}
	}
	return nil
}

func Disable() error {
	return transaction(func(engine uintptr) error {
		present, err := exists(engine)
		if err != nil || !present {
			return err
		}
		if err = removeFilters(engine); err != nil {
			return err
		}
		if err = call("FwpmSubLayerDeleteByKey0", engine, uintptr(unsafe.Pointer(&sublayerKey))); err != nil {
			return err
		}
		return call("FwpmProviderDeleteByKey0", engine, uintptr(unsafe.Pointer(&providerKey)))
	})
}

var layers4 = []windows.GUID{cFWPM_LAYER_ALE_AUTH_CONNECT_V4, cFWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4}
var layers6 = []windows.GUID{cFWPM_LAYER_ALE_AUTH_CONNECT_V6, cFWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6}
var allLayers = append(append([]windows.GUID(nil), layers4...), layers6...)

func condition(key windows.GUID, kind wtFwpDataType, value uintptr) wtFwpmFilterCondition0 {
	return wtFwpmFilterCondition0{fieldKey: key, matchType: cFWP_MATCH_EQUAL, conditionValue: wtFwpConditionValue0{_type: kind, value: value}}
}

func add(engine uintptr, name string, layers []windows.GUID, weight uint8, permit bool, conditions ...wtFwpmFilterCondition0) error {
	filter := wtFwpmFilter0{displayData: display(name), providerKey: &providerKey, subLayerKey: sublayerKey,
		weight: wtFwpValue0{_type: cFWP_UINT8, value: uintptr(weight)}, numFilterConditions: uint32(len(conditions)),
		action: wtFwpmAction0{_type: cFWP_ACTION_BLOCK}}
	if permit {
		filter.action._type = cFWP_ACTION_PERMIT
	}
	if len(conditions) > 0 {
		filter.filterCondition = &conditions[0]
	}
	for _, layer := range layers {
		filter.layerKey = layer
		var id uint64
		if err := call("FwpmFilterAdd0", engine, uintptr(unsafe.Pointer(&filter)), 0, uintptr(unsafe.Pointer(&id))); err != nil {
			return err
		}
	}
	return nil
}

func permitProgram(engine uintptr, path string, layers []windows.GUID, scope []wtFwpmFilterCondition0) error {
	file, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	var appID *wtFwpByteBlob
	if err = call("FwpmGetAppIdFromFileName0", uintptr(unsafe.Pointer(file)), uintptr(unsafe.Pointer(&appID))); err != nil {
		return err
	}
	defer release(unsafe.Pointer(&appID))
	return add(engine, "transport application", layers, 15, true, append([]wtFwpmFilterCondition0{condition(cFWPM_CONDITION_ALE_APP_ID, cFWP_BYTE_BLOB_TYPE, uintptr(unsafe.Pointer(appID)))}, scope...)...)
}

func withPrefix(prefix netip.Prefix, install func([]windows.GUID, wtFwpmFilterCondition0) error) error {
	prefix = prefix.Masked()
	if prefix.Addr().Is4() {
		ip := prefix.Addr().As4()
		mask := wtFwpV4AddrAndMask{addr: binary.BigEndian.Uint32(ip[:]), mask: ^uint32(0) << (32 - prefix.Bits())}
		err := install(layers4, condition(cFWPM_CONDITION_IP_REMOTE_ADDRESS, cFWP_V4_ADDR_MASK, uintptr(unsafe.Pointer(&mask))))
		runtime.KeepAlive(&mask)
		return err
	}
	mask := wtFwpV6AddrAndMask{addr: prefix.Addr().As16(), prefixLength: uint8(prefix.Bits())}
	err := install(layers6, condition(cFWPM_CONDITION_IP_REMOTE_ADDRESS, cFWP_V6_ADDR_MASK, uintptr(unsafe.Pointer(&mask))))
	runtime.KeepAlive(&mask)
	return err
}

type ProgramEndpoint struct {
	Path    string
	Address netip.AddrPort
}

// Apply replaces only this application's filters. A failed transaction leaves
// the previous policy in place, including the default block.
func Apply(programs []ProgramEndpoint, luid uint64, protected []netip.Prefix) error {
	return apply(programs, luid, protected, nil)
}

func apply(programs []ProgramEndpoint, luid uint64, protected []netip.Prefix, scope []wtFwpmFilterCondition0) error {
	return transaction(func(engine uintptr) error {
		install := func(name string, layers []windows.GUID, weight uint8, permit bool, conditions ...wtFwpmFilterCondition0) error {
			return add(engine, name, layers, weight, permit, append(conditions, scope...)...)
		}
		if err := register(engine); err != nil {
			return err
		}
		if err := removeFilters(engine); err != nil {
			return err
		}
		for _, program := range programs {
			if err := withPrefix(netip.PrefixFrom(program.Address.Addr(), program.Address.Addr().BitLen()), func(layers []windows.GUID, address wtFwpmFilterCondition0) error {
				conds := append([]wtFwpmFilterCondition0{address, condition(cFWPM_CONDITION_IP_REMOTE_PORT, cFWP_UINT16, uintptr(program.Address.Port()))}, scope...)
				return permitProgram(engine, program.Path, layers, conds)
			}); err != nil {
				return err
			}
		}
		loop := condition(cFWPM_CONDITION_FLAGS, cFWP_UINT32, uintptr(cFWP_CONDITION_FLAG_IS_LOOPBACK))
		loop.matchType = cFWP_MATCH_FLAGS_ALL_SET
		if err := install("loopback", allLayers, 14, true, loop); err != nil {
			return err
		}
		if luid != 0 {
			if err := install("AmneziaWG interface", allLayers, 14, true, condition(cFWPM_CONDITION_IP_LOCAL_INTERFACE, cFWP_UINT64, uintptr(unsafe.Pointer(&luid)))); err != nil {
				return err
			}
			runtime.KeepAlive(&luid)
		}
		for _, prefix := range protected {
			if err := withPrefix(prefix, func(layers []windows.GUID, addr wtFwpmFilterCondition0) error {
				return install("AllowedIPs outside AmneziaWG", layers, 0, false, addr)
			}); err != nil {
				return err
			}
		}
		return nil
	})
}
