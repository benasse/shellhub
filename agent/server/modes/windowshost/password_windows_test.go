package windowshost

import (
	"errors"
	"testing"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

type testPasswordToken struct {
	sid              string
	sidErr, closeErr error
	closed, queried  int
}

func (t *testPasswordToken) SID() (string, error) { t.queried++; return t.sid, t.sidErr }
func (t *testPasswordToken) Close() error         { t.closed++; return t.closeErr }

type trackedPasswordToken struct {
	passwordToken
	closed *bool
}

func (t trackedPasswordToken) Close() error {
	err := t.passwordToken.Close()
	*t.closed = err == nil
	return err
}

func TestWindowsPasswordValidationAndCleanup(t *testing.T) {
	for _, tc := range []struct {
		name      string
		token     *testPasswordToken
		nativeErr error
		want      bool
	}{
		{"valid", &testPasswordToken{sid: "process-sid"}, nil, true},
		{"wrong password", nil, windows.ERROR_LOGON_FAILURE, false},
		{"native error with token", &testPasswordToken{sid: "process-sid"}, windows.ERROR_LOGON_FAILURE, false},
		{"different SID", &testPasswordToken{sid: "other-sid"}, nil, false},
		{"query error", &testPasswordToken{sidErr: errors.New("query")}, nil, false},
		{"close error", &testPasswordToken{sid: "process-sid", closeErr: errors.New("close")}, nil, false},
		{"missing token", nil, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var captured []uint16
			got := verifyLocalPassword("local-agent", "été 🔑", func(user string) (string, error) {
				if user != "local-agent" {
					t.Fatal("wrong local username")
				}
				return "process-sid", nil
			}, func(user string, buffer []uint16) (passwordToken, error) {
				captured = buffer
				if string(utf16.Decode(buffer[:len(buffer)-1])) != "été 🔑" || buffer[len(buffer)-1] != 0 {
					t.Fatal("password encoding changed")
				}
				if tc.token == nil {
					return nil, tc.nativeErr
				}
				return tc.token, tc.nativeErr
			})
			if got != tc.want {
				t.Fatalf("accepted=%v want=%v", got, tc.want)
			}
			for _, v := range captured[:cap(captured)] {
				if v != 0 {
					t.Fatal("password buffer not cleared")
				}
			}
			if tc.token != nil && tc.token.closed != 1 {
				t.Fatalf("token closed %d times", tc.token.closed)
			}
		})
	}
}

func TestWindowsPasswordRejectsBeforeNativeLogon(t *testing.T) {
	for _, tc := range []struct{ user, password string }{
		{"", "secret"}, {`.\local-agent`, "secret"}, {`DOMAIN\local-agent`, "secret"}, {"agent@example.test", "secret"},
		{"local-agent", ""}, {"local-agent", "nul\x00tail"}, {"local-agent", string([]byte{0xff})},
	} {
		if verifyLocalPassword(tc.user, tc.password, func(string) (string, error) { t.Fatal("invalid input reached identity check"); return "", nil }, func(string, []uint16) (passwordToken, error) { t.Fatal("invalid input reached logon"); return nil, nil }) {
			t.Fatal("invalid input accepted")
		}
	}
	for _, err := range []error{errors.New("wrong process identity"), errors.New("not an effective administrator"), errors.New("profile missing")} {
		if verifyLocalPassword("local-agent", "secret", func(string) (string, error) { return "", err }, func(string, []uint16) (passwordToken, error) {
			t.Fatal("invalid identity reached logon")
			return nil, nil
		}) {
			t.Fatal("invalid identity accepted")
		}
	}
}

func TestWindowsPasswordNativeArgumentsAndHandleClosed(t *testing.T) {
	for _, nativeErr := range []error{nil, windows.ERROR_LOGON_FAILURE} {
		var process windows.Token
		if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY, &process); err != nil {
			t.Fatal(err)
		}
		var duplicate windows.Token
		err := windows.DuplicateTokenEx(process, windows.TOKEN_QUERY, nil, windows.SecurityImpersonation, windows.TokenImpersonation, &duplicate)
		process.Close()
		if err != nil {
			t.Fatal(err)
		}
		closed := false
		t.Cleanup(func() {
			if !closed {
				_ = duplicate.Close()
			}
		})
		u, err := duplicate.GetTokenUser()
		if err != nil {
			t.Fatal(err)
		}
		previous := callLogonUser
		func() {
			defer func() { callLogonUser = previous }()
			callLogonUser = func(user, domain, password *uint16, kind, provider uint32, token *windows.Token) error {
				if windows.UTF16PtrToString(user) != "local-agent" || windows.UTF16PtrToString(domain) != "." || kind != 3 || provider != 0 {
					t.Fatal("native logon parameters changed")
				}
				*token = duplicate
				return nativeErr
			}
			got := verifyLocalPassword("local-agent", "secret", func(string) (string, error) { return u.User.Sid.String(), nil }, func(username string, password []uint16) (passwordToken, error) {
				token, err := localNetworkLogon(username, password)
				if token != nil {
					token = trackedPasswordToken{passwordToken: token, closed: &closed}
				}
				return token, err
			})
			if got != (nativeErr == nil) {
				t.Fatalf("accepted=%v error=%v", got, nativeErr)
			}
		}()
		if !closed {
			t.Fatal("native token was not successfully closed")
		}
	}
}
