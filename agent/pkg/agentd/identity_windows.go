package agentd

import (
	"errors"
	"fmt"
	"github.com/shellhub-io/shellhub/agent/pkg/sysinfo"
	"github.com/shellhub-io/shellhub/pkg/models"
	"net"
	"os"
	"path/filepath"
	"strings"
)

func (a *Agent) generateDeviceIdentity() error {
	id, err := persistentWindowsIdentity(a.config.PrivateKey+".identity", a.config.PreferredIdentity, sysinfo.PrimaryInterface)
	if err != nil {
		return err
	}
	a.Identity = &models.DeviceIdentity{MAC: id}
	return nil
}

func persistentWindowsIdentity(path, preferred string, primary func() (*net.Interface, error)) (string, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		id := strings.TrimSpace(string(data))
		if id == "" {
			return "", errors.New("persisted Windows identity is empty")
		}
		if preferred != "" && preferred != id {
			return "", errors.New("preferred identity differs from persisted Windows identity")
		}
		return id, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	id := preferred
	if id == "" {
		iface, err := primary()
		if err != nil {
			return "", err
		}
		id = iface.HardwareAddr.String()
	}
	if strings.TrimSpace(id) != id || id == "" || strings.ContainsAny(id, "\r\n") {
		return "", errors.New("invalid Windows identity")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	// Publish only a complete file. A competing start may win; its persisted
	// identity is then authoritative instead of being overwritten.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".identity-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.WriteString(id + "\n"); err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return "", err
	}
	if closeErr != nil {
		return "", closeErr
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return persistentWindowsIdentity(path, preferred, primary)
		}
		return "", fmt.Errorf("persist Windows identity: %w", err)
	}
	return id, nil
}
