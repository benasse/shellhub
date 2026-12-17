package agentd

import (
	"github.com/shellhub-io/shellhub/agent/server/modes"
	"path/filepath"
	"testing"
)

func TestWindowsUnconfiguredModeRefusesRemoteAccess(t *testing.T) {
	mode := new(WindowsHostMode)
	if mode.Password(nil, "Administrator", "anything") || mode.PublicKey(nil, "Administrator", nil) {
		t.Fatal("unconfigured Windows mode allowed SSH access")
	}
	if !networkProxyDisabled(mode) {
		t.Fatal("Windows network proxy enabled")
	}
	if _, ok := any(mode).(modes.Subsystemer); ok {
		t.Fatal("phase 1 advertises SFTP")
	}
	if mode.Shell(nil) == nil || mode.Exec(nil) == nil || mode.Heredoc(nil) == nil {
		t.Fatal("phase 1 accepted a shell")
	}
	info, err := mode.GetInfo()
	if err != nil || info.ID != "windows" || info.Name == "" {
		t.Fatalf("Windows detection: %+v, %v", info, err)
	}
}

func TestWindowsPathsAreAbsolute(t *testing.T) {
	if !filepath.IsAbs(DefaultPrivateKeyPath()) || !filepath.IsAbs(platformEnvFilePath()) {
		t.Fatal("paths depend on working directory")
	}
	if filepath.Base(DefaultPrivateKeyPath()) != "device.key" || filepath.Base(platformEnvFilePath()) != "config.env" {
		t.Fatal("unexpected Windows file names")
	}
}
