package windowshost

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

func sessionIdentity(username string) (string, error) {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return "", err
	}
	if user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return "", errors.New("Windows sessions must never run as SYSTEM")
	}
	computer, err := os.Hostname()
	if err != nil {
		return "", err
	}
	expected, domain, _, err := windows.LookupSID(computer, username)
	if err != nil {
		return "", fmt.Errorf("look up dedicated local account: %w", err)
	}
	if !strings.EqualFold(domain, computer) || !windows.EqualSid(expected, user.User.Sid) {
		return "", errors.New("agent process does not run as the configured local Windows account")
	}
	if !token.IsElevated() {
		return "", errors.New("dedicated Windows account requires effective administrator privileges")
	}
	profile, err := token.GetUserProfileDirectory()
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(profile) {
		return "", errors.New("dedicated Windows profile is not an absolute path")
	}
	info, err := os.Stat(profile)
	if err != nil || !info.IsDir() {
		return "", errors.New("dedicated Windows profile must be initialized before serving sessions")
	}
	return profile, nil
}
