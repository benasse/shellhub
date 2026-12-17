package agentd

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsIdentitySurvivesAdapterChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device.key.identity")
	first := func() (*net.Interface, error) {
		return &net.Interface{HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}}, nil
	}
	id, err := persistentWindowsIdentity(path, "", first)
	if err != nil {
		t.Fatal(err)
	}
	if id != "02:00:00:00:00:01" {
		t.Fatalf("unexpected identity %q", id)
	}
	// A later start must not need the network or derive a new identity.
	again, err := persistentWindowsIdentity(path, "", func() (*net.Interface, error) { t.Fatal("adapter queried after persistence"); return nil, nil })
	if err != nil || again != id {
		t.Fatalf("identity changed: %q, %v", again, err)
	}
	if _, err := persistentWindowsIdentity(path, "replacement", first); err == nil {
		t.Fatal("identity override accepted")
	}
}

func TestWindowsIdentityDoesNotReplaceDamagedState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := persistentWindowsIdentity(path, "", func() (*net.Interface, error) { t.Fatal("damaged identity silently replaced"); return nil, nil })
	if err == nil {
		t.Fatal("empty identity accepted")
	}
}

func TestWindowsIdentityFirstStartWithoutNetwork(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity")
	_, err := persistentWindowsIdentity(path, "", func() (*net.Interface, error) { return nil, errors.New("offline") })
	if err == nil {
		t.Fatal("missing interface accepted without an explicit identity")
	}
	id, err := persistentWindowsIdentity(path, "fixed-device", nil)
	if err != nil || id != "fixed-device" {
		t.Fatalf("explicit identity: %q, %v", id, err)
	}
}
