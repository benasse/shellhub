package agentd

import (
	"bufio"
	"fmt"
	"github.com/shellhub-io/shellhub/agent/pkg/keygen"
	"github.com/shellhub-io/shellhub/pkg/envs"
	"os"
	"path/filepath"
	"strings"
)

// LoadWindowsServiceConfig never takes agent settings from the inherited
// environment. The installer owns this UTF-8, unquoted KEY=value file.
func LoadWindowsServiceConfig(path string) (*Config, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("service configuration path must be absolute")
	}
	if err := keygen.ValidatePrivateFile(path); err != nil {
		return nil, fmt.Errorf("unsafe service configuration: %w", err)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	allowed := map[string]bool{"SERVER_ADDRESS": true, "TENANT_ID": true, "PROVISIONING_KEY": true, "WINDOWS_USERNAME": true, "PRIVATE_KEY": true, "TRANSPORT_VERSION": true, "PREFERRED_HOSTNAME": true, "KEEPALIVE_INTERVAL": true}
	values := map[string]string{}
	scan := bufio.NewScanner(f)
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if key == "SHELLHUB_SINGLE_USER_PASSWORD" || key == "SHELLHUB_SIMPLE_USER_PASSWORD" {
			return nil, fmt.Errorf("static ShellHub passwords are unsupported on Windows; use the configured local Windows account password")
		}
		if !ok || !allowed[strings.TrimPrefix(key, envPrefix)] || !strings.HasPrefix(key, envPrefix) {
			return nil, fmt.Errorf("unsupported service configuration entry")
		}
		if _, exists := values[key]; exists {
			return nil, fmt.Errorf("duplicate service configuration entry %s", key)
		}
		values[key] = value
	}
	if err := scan.Err(); err != nil {
		return nil, err
	}
	cfg, _, err := LoadConfigFromEnv(envs.Map(values))
	if err != nil {
		return nil, fmt.Errorf("invalid service configuration: %w", err)
	}
	if err := validateWindowsHTTPS(cfg.ServerAddress); err != nil {
		return nil, err
	}
	expected := filepath.Join(filepath.Dir(path), "device.key")
	if !filepath.IsAbs(cfg.PrivateKey) || !strings.EqualFold(filepath.Clean(cfg.PrivateKey), expected) {
		return nil, fmt.Errorf("service device key must be device.key alongside its configuration")
	}
	if cfg.TransportVersion != 1 && cfg.TransportVersion != 2 {
		return nil, fmt.Errorf("unsupported Windows transport version")
	}
	return cfg, nil
}
