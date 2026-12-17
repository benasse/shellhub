package agentd

import (
	"errors"
	"fmt"
	"github.com/shellhub-io/shellhub/agent/pkg/keygen"
	"github.com/shellhub-io/shellhub/pkg/envs"
	"net/url"
	"os"
	"path/filepath"
)

// WindowsDataDirectory is independent of the working directory and user profile.
const WindowsDataDirectory = `C:\ProgramData\ShellHub`

func platformEnvFilePath() string {
	return filepath.Join(WindowsDataDirectory, "config.env")
}

func DefaultPrivateKeyPath() string {
	return filepath.Join(WindowsDataDirectory, "device.key")
}

// LoadWindowsConfig applies the system config before Windows defaults, keeping
// explicit environment settings authoritative over the config file.
func LoadWindowsConfig() (*Config, error) {
	if _, err := os.Lstat(defaultEnvFilePath); err == nil {
		if err := keygen.ValidatePrivateFile(defaultEnvFilePath); err != nil {
			return nil, fmt.Errorf("unsafe Windows configuration: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	applyEnvFileFallback(defaultEnvFilePath)
	if _, set := os.LookupEnv(envPrefix + "PRIVATE_KEY"); !set {
		if err := os.Setenv(envPrefix+"PRIVATE_KEY", DefaultPrivateKeyPath()); err != nil {
			return nil, err
		}
	}
	cfg, _, err := LoadConfigFromEnv(envs.OS())
	if err != nil {
		return nil, fmt.Errorf("invalid Windows configuration: %w", err)
	}
	if err := validateWindowsHTTPS(cfg.ServerAddress); err != nil {
		return nil, err
	}
	return cfg, nil
}

func validateWindowsHTTPS(address string) error {
	server, err := url.ParseRequestURI(address)
	if err != nil || server.Scheme != "https" || server.Host == "" || server.User != nil {
		return errors.New("Windows requires an HTTPS server address without embedded credentials")
	}
	return nil
}
