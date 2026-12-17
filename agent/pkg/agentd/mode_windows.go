package agentd

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode"

	gliderssh "github.com/gliderlabs/ssh"
	"github.com/shellhub-io/shellhub/agent/pkg/sysinfo"
	"github.com/shellhub-io/shellhub/agent/server"
	"github.com/shellhub-io/shellhub/agent/server/modes/keyauth"
	"github.com/shellhub-io/shellhub/agent/server/modes/windowshost"
	"github.com/shellhub-io/shellhub/pkg/api/client"
	"github.com/shellhub-io/shellhub/pkg/models"
	log "github.com/sirupsen/logrus"
	gossh "golang.org/x/crypto/ssh"
)

// WindowsHostMode uses a configured local login and fresh API authorization.
// Sessions run under the configured dedicated process identity.
type WindowsHostMode struct {
	username    string
	authorize   keyauth.Authorize
	credentials func() (device, token string)
	authTimeout time.Duration
	sessions    *windowshost.Sessioner
	password    func(string) bool
}

// NewWindowsHostMode creates a host mode restricted to one local Windows login.
func NewWindowsHostMode(username string) (*WindowsHostMode, error) {
	if username == "" || len(username) > 20 || strings.TrimSpace(username) != username || strings.ContainsAny(username, `\/"[]:;|=,+*?<>@`) || strings.IndexFunc(username, unicode.IsControl) >= 0 || strings.HasSuffix(username, ".") {
		return nil, errors.New("SHELLHUB_WINDOWS_USERNAME must name a dedicated local Windows account (1-20 characters)")
	}
	return &WindowsHostMode{username: username, authTimeout: 10 * time.Second}, nil
}

// GetInfo reports the Windows release used to identify the device.
func (*WindowsHostMode) GetInfo() (*Info, error) {
	release, err := sysinfo.WindowsRelease()
	if err != nil {
		return nil, err
	}
	return &Info{ID: release.ID, Name: release.Name}, nil
}

// DisableNetworkProxy disables the Unix network proxy on Windows.
func (*WindowsHostMode) DisableNetworkProxy() bool { return true }

// AllowSessionRequest permits shell, exec and subsystem requests when sessions are enabled.
func (m *WindowsHostMode) AllowSessionRequest(request string) bool {
	return m.sessions != nil && (request == server.RequestTypeShell || request == server.RequestTypeExec || request == server.RequestTypeSubsystem)
}

// EnableSessions validates and enables sessions for the dedicated local account.
func (m *WindowsHostMode) EnableSessions() error {
	sessions, err := windowshost.NewSessioner(m.username)
	if err != nil {
		return err
	}
	m.sessions = sessions
	m.password = sessions.ValidatePassword
	return nil
}

// AllocatePty validates terminal dimensions before allocating the Windows terminal.
func (m *WindowsHostMode) AllocatePty(ctx gliderssh.Context, session gliderssh.Session, pty gliderssh.Pty) (func() error, error) {
	if m.sessions == nil {
		return nil, errWindowsSessionsUnavailable
	}
	if pty.Window.Width < 1 {
		pty.Window.Width = 80
	}
	if pty.Window.Height < 1 {
		pty.Window.Height = 24
	}
	if pty.Window.Width > 32767 || pty.Window.Height > 32767 {
		return nil, errors.New("Windows terminal dimensions exceed the supported range")
	}
	return gliderssh.AllocatePtyHandler(ctx, session, pty)
}

// Serve configures API authorization and the restricted SSH server.
func (m *WindowsHostMode) Serve(agent *Agent) {
	m.authorize = func(ctx context.Context, req *models.PublicKeyAuthRequest, token string) (*models.PublicKeyAuthResponse, error) {
		return client.AuthPublicKeyWithContext(ctx, agent.cli, req, token)
	}
	m.credentials = func() (string, string) { auth := agent.auth(); return auth.Name, auth.Token }
	agent.server = server.NewServer(m, windowsSSHServerConfig(agent.config))
}

func windowsSSHServerConfig(cfg *Config) *server.Config {
	return &server.Config{
		PrivateKey: cfg.PrivateKey, KeepAliveInterval: cfg.KeepAliveInterval,
		Features: server.LocalPortForwardFeature, RestrictSessions: true,
	}
}

// Password verifies the password of the dedicated local Windows account.
func (m *WindowsHostMode) Password(ctx gliderssh.Context, username, password string) bool {
	if ctx == nil || m.username == "" || username != m.username || ctx.User() != m.username || m.password == nil || password == "" || strings.ContainsRune(password, '\x00') {
		return false
	}
	accepted := m.password(password)
	log.WithFields(log.Fields{"username": username, "method": "password", "accepted": accepted}).Info("Windows SSH authentication")
	return accepted
}

// PublicKey verifies fresh signed ShellHub authorization for the dedicated local login.
func (m *WindowsHostMode) PublicKey(ctx gliderssh.Context, username string, key gliderssh.PublicKey) bool {
	if ctx == nil || key == nil {
		return false
	}
	entry := log.WithFields(log.Fields{"username": username, "fingerprint": gossh.FingerprintSHA256(key)})
	if m.username == "" || username != m.username || ctx.User() != m.username || m.credentials == nil || m.authorize == nil {
		entry.Warn("Windows SSH login refused")
		return false
	}
	timeout := m.authTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	bounded, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	device, token := m.credentials()
	err := keyauth.Verify(bounded, m.authorize, username, device, token, key)
	if err != nil {
		entry.WithError(err).Warn("Windows SSH authentication refused")
		return false
	}
	entry.Info("Windows SSH authentication accepted")
	return true
}

var errWindowsSessionsUnavailable = errors.New("Windows sessions require the configured dedicated process identity")

// Shell runs an interactive terminal or reads a script from standard input.
func (m *WindowsHostMode) Shell(session gliderssh.Session) error {
	if m.sessions == nil {
		return errWindowsSessionsUnavailable
	}
	return m.sessions.Shell(session)
}

// Heredoc runs a PowerShell script received on standard input.
func (m *WindowsHostMode) Heredoc(session gliderssh.Session) error {
	if m.sessions == nil {
		return errWindowsSessionsUnavailable
	}
	return m.sessions.Heredoc(session)
}

// Exec runs the SSH command with separate standard output and error streams.
func (m *WindowsHostMode) Exec(session gliderssh.Session) error {
	if m.sessions == nil {
		return errWindowsSessionsUnavailable
	}
	return m.sessions.Exec(session)
}

var _ Mode = (*WindowsHostMode)(nil)

// SFTP serves files under the dedicated local Windows identity.
func (m *WindowsHostMode) SFTP(session gliderssh.Session) error {
	if m.sessions == nil {
		return errWindowsSessionsUnavailable
	}
	return m.sessions.SFTP(session)
}
