package wfp

import (
	"errors"
	"flag"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var kernelTest = flag.Bool("awg-kernel-test", false, "run the isolated WFP connectivity test")

func TestKernelPolicyReadOnly(t *testing.T) {
	active, err := Active()
	if errors.Is(err, syscall.Errno(windows.ERROR_ACCESS_DENIED)) {
		t.Skip("WFP read access is unavailable in this test account")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Windows WFP read succeeded; application policy present: %v", active)
}

// Every test filter is scoped to this test binary and separate WFP object IDs.
// The user's applications, VPN and DNS configuration are never filtered here.
func TestKernelKillSwitch(t *testing.T) {
	if !*kernelTest && os.Getenv("AWG_TEST_WFP") != "1" {
		t.Skip("requires elevated, isolated Windows filtering test")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("administrator token required")
	}
	providerKey.Data1 = 0xf9309127
	sublayerKey.Data1 = 0xec80bc53
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		t.Fatal(err)
	}
	var appID *wtFwpByteBlob
	if err = call("FwpmGetAppIdFromFileName0", uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(&appID))); err != nil {
		t.Fatal(err)
	}
	defer release(unsafe.Pointer(&appID))
	scope := []wtFwpmFilterCondition0{condition(cFWPM_CONDITION_ALE_APP_ID, cFWP_BYTE_BLOB_TYPE, uintptr(unsafe.Pointer(appID)))}
	if os.Getenv("AWG_TEST_WFP_CRASH") == "1" {
		if err = apply(nil, 0, []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32")}, scope); err != nil {
			t.Fatal(err)
		}
		os.Exit(29) // Intentionally skip all defers: kernel policy must survive.
	}
	if err = Disable(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := Disable(); err != nil {
			t.Error(err)
		}
	}()
	connect := func() error {
		c, e := net.DialTimeout("tcp4", "1.1.1.1:443", 3*time.Second)
		if e == nil {
			c.Close()
		}
		return e
	}
	if err = connect(); err != nil {
		t.Fatalf("baseline TCP connectivity unavailable: %v", err)
	}
	outside := func() error {
		c, e := net.DialTimeout("tcp4", "1.0.0.1:443", 3*time.Second)
		if e == nil {
			c.Close()
		}
		return e
	}
	if err = outside(); err != nil {
		t.Fatalf("outside-prefix baseline failed: %v", err)
	}
	child := exec.Command(exe, "-test.run=^TestKernelKillSwitch$", "-test.v", "-awg-kernel-test")
	child.Env = append(os.Environ(), "AWG_TEST_WFP_CRASH=1")
	child.SysProcAttr = &windows.SysProcAttr{HideWindow: true}
	out, crashErr := child.CombinedOutput()
	if child.ProcessState == nil || child.ProcessState.ExitCode() != 29 {
		t.Fatalf("crash child failed: %v %s", crashErr, out)
	}
	if active, e := Active(); e != nil || !active {
		t.Fatalf("policy did not survive process termination: %v", e)
	}
	if err = connect(); err == nil {
		t.Fatal("TCP escaped kill switch after process termination")
	}
	if err = outside(); err != nil {
		t.Fatalf("outside-prefix traffic was blocked: %v", err)
	}
	t.Log("TCP blocked inside prefix, allowed outside prefix after abrupt termination")
	if err = apply([]ProgramEndpoint{{`Z:\does-not-exist\xray.exe`, netip.MustParseAddrPort("1.1.1.1:443")}}, 0, nil, scope); err == nil {
		t.Fatal("invalid policy replacement unexpectedly succeeded")
	}
	if err = connect(); err == nil {
		t.Fatal("failed transaction removed the existing block")
	}
	t.Log("Failed policy update retained the previous block")
	// An explicitly allowed application has priority over the default block.
	if err = transaction(func(engine uintptr) error { return permitProgram(engine, exe, allLayers, nil) }); err != nil {
		t.Fatal(err)
	}
	if err = connect(); err != nil {
		t.Fatalf("transport exemption did not work: %v", err)
	}
	if err = Disable(); err != nil {
		t.Fatal(err)
	}
	if active, e := Active(); e != nil || active {
		t.Fatalf("cleanup left active filters: %v", e)
	}
	if err = connect(); err != nil {
		t.Fatalf("connectivity did not recover: %v", err)
	}
	t.Log("Transport exemption and explicit removal restored TCP connectivity")
}
