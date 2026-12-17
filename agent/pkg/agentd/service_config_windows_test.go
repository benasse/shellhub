package agentd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func serviceConfig(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.env")
	text := "SHELLHUB_SERVER_ADDRESS=https://shellhub.example.com\nSHELLHUB_TENANT_ID=11111111-2222-4333-8444-555555555555\nSHELLHUB_WINDOWS_USERNAME=service-test\nSHELLHUB_PRIVATE_KEY=" + filepath.Join(dir, "device.key") + "\nSHELLHUB_TRANSPORT_VERSION=2\n"
	return path, text
}
func TestWindowsServiceConfigIgnoresAmbientSettings(t *testing.T) {
	path, text := serviceConfig(t)
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHELLHUB_SERVER_ADDRESS", "http://untrusted.invalid")
	t.Setenv("SHELLHUB_WINDOWS_USERNAME", "SYSTEM")
	cfg, e := LoadWindowsServiceConfig(path)
	if e != nil || cfg.ServerAddress != "https://shellhub.example.com" || cfg.WindowsUsername != "service-test" {
		t.Fatalf("cfg=%+v err=%v", cfg, e)
	}
}

func TestWindowsServiceConfigRejectsStaticPasswords(t *testing.T) {
	for _, key := range []string{"SHELLHUB_SINGLE_USER_PASSWORD", "SHELLHUB_SIMPLE_USER_PASSWORD"} {
		path, text := serviceConfig(t)
		if err := os.WriteFile(path, []byte(text+key+"=obsolete\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadWindowsServiceConfig(path); err == nil || !strings.Contains(err.Error(), "local Windows account password") {
			t.Fatalf("static password setting did not produce the migration message: %v", err)
		}
	}
}
func TestWindowsServiceConfigRejectsAmbiguousAndUnsafeFiles(t *testing.T) {
	for _, change := range []func(string) string{func(s string) string { return s + "SHELLHUB_WINDOWS_USERNAME=other\n" }, func(s string) string { return s + "PATH=C:\\unsafe\n" }, func(s string) string {
		return strings.Replace(s, "https://shellhub.example.com", "http://shellhub.example.com", 1)
	}, func(s string) string { return strings.Replace(s, "device.key", "other.key", 1) }} {
		path, text := serviceConfig(t)
		if e := os.WriteFile(path, []byte(change(text)), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e := LoadWindowsServiceConfig(path); e == nil {
			t.Fatal("unsafe config accepted")
		}
	}
}
