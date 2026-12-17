package windowshost

import (
	"errors"
	"runtime"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

type passwordToken interface {
	SID() (string, error)
	Close() error
}

type networkPasswordToken windows.Token

func (t networkPasswordToken) SID() (string, error) {
	u, err := windows.Token(t).GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}
func (t networkPasswordToken) Close() error { return windows.Token(t).Close() }

var logonUserW = windows.NewLazySystemDLL("advapi32.dll").NewProc("LogonUserW")

var callLogonUser = func(user, domain, password *uint16, logonType, provider uint32, token *windows.Token) error {
	ok, _, callErr := logonUserW.Call(uintptr(unsafe.Pointer(user)), uintptr(unsafe.Pointer(domain)),
		uintptr(unsafe.Pointer(password)), uintptr(logonType), uintptr(provider), uintptr(unsafe.Pointer(token)))
	if ok == 0 {
		if callErr == windows.ERROR_SUCCESS {
			return windows.ERROR_LOGON_FAILURE
		}
		return callErr
	}
	return nil
}

func localNetworkLogon(username string, password []uint16) (passwordToken, error) {
	user, err := windows.UTF16PtrFromString(username)
	if err != nil {
		return nil, err
	}
	domain := [...]uint16{'.', 0}
	var token windows.Token
	callErr := callLogonUser(user, &domain[0], &password[0], 3 /* LOGON32_LOGON_NETWORK */, 0 /* LOGON32_PROVIDER_DEFAULT */, &token)
	runtime.KeepAlive(password)
	var result passwordToken
	if token != 0 {
		result = networkPasswordToken(token)
	}
	if callErr != nil {
		return result, callErr // the caller also closes any handle returned on error
	}
	if result == nil {
		return nil, errors.New("Windows logon returned no token")
	}
	return result, nil
}

func passwordIdentity(username string) (string, error) {
	if _, err := sessionIdentity(username); err != nil {
		return "", err
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

func verifyLocalPassword(username, password string, identity func(string) (string, error), logon func(string, []uint16) (passwordToken, error)) (accepted bool) {
	if username == "" || strings.ContainsAny(username, "\\/@\x00") || password == "" || strings.ContainsRune(password, '\x00') || !utf8.ValidString(password) {
		return false
	}
	expected, err := identity(username)
	if err != nil || expected == "" {
		return false
	}
	buffer := make([]uint16, 0, len(password)+1)
	for _, r := range password {
		if r <= 0xffff {
			buffer = append(buffer, uint16(r))
		} else {
			a, b := utf16.EncodeRune(r)
			buffer = append(buffer, uint16(a), uint16(b))
		}
	}
	buffer = append(buffer, 0)
	defer func() { clear(buffer[:cap(buffer)]); runtime.KeepAlive(buffer) }()
	token, err := logon(username, buffer)
	if token != nil {
		defer func() {
			if token.Close() != nil {
				accepted = false
			}
		}()
	}
	if err != nil || token == nil {
		return false
	}
	sid, err := token.SID()
	return err == nil && sid == expected
}

// ValidatePassword checks only this sessioner's process identity. It does not
// save the password or use the network-logon token to start a session.
func (s *Sessioner) ValidatePassword(password string) bool {
	return verifyLocalPassword(s.username, password, passwordIdentity, localNetworkLogon)
}
