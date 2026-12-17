//go:build !windows

package keygen

import (
	"fmt"
	"os"
	"path/filepath"
)

func openPrivateKeyForWrite(filename string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
		return nil, err
	}
	return os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
}

func ensurePrivateKey(filename string) error {
	info, err := os.Stat(filename)
	if os.IsNotExist(err) {
		return GeneratePrivateKey(filename)
	} else if err != nil {
		return err
	}

	if info.Mode().Perm()&0o077 == 0 {
		return nil
	}

	if err := os.Chmod(filename, 0o600); err != nil {
		return fmt.Errorf("%w: %w", ErrKeyPermissions, err)
	}

	return nil
}
