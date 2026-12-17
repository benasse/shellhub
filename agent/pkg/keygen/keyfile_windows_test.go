package keygen

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func setTestDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsKeyCreationAndReuse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "device.key")
	if err := EnsurePrivateKey(path); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = EnsurePrivateKey(path); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil || string(before) != string(after) {
		t.Fatalf("identity changed: %v", err)
	}
	if err = GeneratePrivateKey(path); !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing key must not be overwritten: %v", err)
	}
}

func TestWindowsInstallationDirectoryExclusive(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("requires an elevated qualification host")
	}
	path := filepath.Join(t.TempDir(), "installation")
	if err := CreateInstallationDirectory(path); err != nil {
		t.Fatal(err)
	}
	if err := CreateInstallationDirectory(path); !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		t.Fatalf("existing directory adopted: %v", err)
	}
	security, err := newKeySecurity()
	if err != nil {
		t.Fatal(err)
	}
	closeParents, err := security.parents(filepath.Join(path, "state"), false, false)
	if err != nil {
		t.Fatal(err)
	}
	closeParents()
}

func TestWindowsKeyRejectsExposedExistingKeyWithoutChangingIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device.key")
	if err := GeneratePrivateKey(path); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Retain the current owner and deliberately expose the key for this test.
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	setTestDACL(t, path, "D:P(A;;FA;;;"+u.User.Sid.String()+")(A;;FR;;;WD)")
	if err = EnsurePrivateKey(path); !errors.Is(err, ErrKeyPermissions) {
		t.Fatalf("exposed key accepted: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil || string(before) != string(after) {
		t.Fatalf("existing key changed: %v", err)
	}
	if err = ValidatePrivateFile(path); !errors.Is(err, ErrKeyPermissions) {
		t.Fatalf("insecure ACL was silently adopted or repaired: %v", err)
	}
}

func TestWindowsKeyRejectsWritableDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "unsafe")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	setTestDACL(t, dir, "D:P(A;OICI;FA;;;"+u.User.Sid.String()+")(A;OICI;FA;;;WD)")
	path := filepath.Join(dir, "device.key")
	if err = EnsurePrivateKey(path); !errors.Is(err, ErrKeyPermissions) {
		t.Fatalf("unsafe directory accepted: %v", err)
	}
	if _, err = os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("key written into unsafe directory: %v", err)
	}
}

func TestWindowsKeyRejectsHardLinks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "device.key")
	if err := EnsurePrivateKey(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, filepath.Join(dir, "alias.key")); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateKey(path); !errors.Is(err, ErrKeyPermissions) {
		t.Fatalf("hard-linked key accepted: %v", err)
	}
}

func TestWindowsKeyRejectsAlternateDataStreams(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device.key:alternate")
	if err := EnsurePrivateKey(path); err == nil {
		t.Fatal("alternate data stream accepted")
	}
}

// Used only by the elevated PowerShell ACL qualification: create a console key
// inside its owned, shared-read test directory, then try it as a different user.
func TestWindowsKeyAtRequestedPath(t *testing.T) {
	path := os.Getenv("SHELLHUB_KEY_TEST_PATH")
	if path == "" {
		t.Skip("standalone ACL qualification only")
	}
	if !filepath.IsAbs(path) || filepath.Base(path) != "console.key" {
		t.Fatal("invalid qualification key path")
	}
	if err := EnsurePrivateKey(path); err != nil {
		t.Fatal(err)
	}
}
