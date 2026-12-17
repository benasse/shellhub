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
}

func NewWindowsHostMode(username string) (*WindowsHostMode, error) {
	if username == "" || len(username) > 20 || strings.TrimSpace(username) != username || strings.ContainsAny(username, `\/"[]:;|=,+*?<>@`) || strings.IndexFunc(username, unicode.IsControl) >= 0 || strings.HasSuffix(username, ".") {
		return nil, errors.New("SHELLHUB_WINDOWS_USERNAME must name a dedicated local Windows account (1-20 characters)")
	}
	return &WindowsHostMode{username: username, authTimeout: 10 * time.Second}, nil
}

func (*WindowsHostMode) GetInfo() (*Info, error) {
	release, err := sysinfo.WindowsRelease()
	if err != nil {
		return nil, err
	}
	return &Info{ID: release.ID, Name: release.Name}, nil
}

func (*WindowsHostMode) DisableNetworkProxy() bool { return true }
func (m *WindowsHostMode) AllowSessionRequest(request string) bool {
	return m.sessions != nil && (request == server.RequestTypeShell || request == server.RequestTypeExec || request == server.RequestTypeSubsystem)
}

func (m *WindowsHostMode) EnableSessions() error {
	sessions, err := windowshost.NewSessioner(m.username)
	if err != nil {
		return err
	}
	m.sessions = sessions
	return nil
}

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

func (m *WindowsHostMode) Serve(agent *Agent) {
	m.authorize = func(ctx context.Context, req *models.PublicKeyAuthRequest, token string) (*models.PublicKeyAuthResponse, error) {
		return client.AuthPublicKeyWithContext(ctx, agent.cli, req, token)
	}
	m.credentials = func() (string, string) { auth := agent.auth(); return auth.Name, auth.Token }
	agent.server = server.NewServer(m, windowsSSHServerConfig(agent.config))
}

// windowsSSHServerConfig keeps session restrictions separate from direct-tcpip.
// Both OpenSSH -L and -D use direct-tcpip; destinations are reached as the
// dedicated service account, subject to the host network and firewall policy.
func windowsSSHServerConfig(cfg *Config) *server.Config {
	return &server.Config{
		PrivateKey: cfg.PrivateKey, KeepAliveInterval: cfg.KeepAliveInterval,
		Features: server.LocalPortForwardFeature, PublicKeyOnly: true, RestrictSessions: true,
	}
}

func (*WindowsHostMode) Password(gliderssh.Context, string, string) bool { return false }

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

func (m *WindowsHostMode) Shell(session gliderssh.Session) error {
	if m.sessions == nil {
		return errWindowsSessionsUnavailable
	}
	return m.sessions.Shell(session)
}
func (m *WindowsHostMode) Heredoc(session gliderssh.Session) error {
	if m.sessions == nil {
		return errWindowsSessionsUnavailable
	}
	return m.sessions.Heredoc(session)
}
func (m *WindowsHostMode) Exec(session gliderssh.Session) error {
	if m.sessions == nil {
		return errWindowsSessionsUnavailable
	}
	return m.sessions.Exec(session)
}

var _ Mode = (*WindowsHostMode)(nil)

func (m *WindowsHostMode) SFTP(session gliderssh.Session) error {
	if m.sessions == nil {
		return errWindowsSessionsUnavailable
	}
	return m.sessions.SFTP(session)
}
