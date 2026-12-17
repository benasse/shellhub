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
	"github.com/shellhub-io/shellhub/pkg/api/client"
	"github.com/shellhub-io/shellhub/pkg/models"
	log "github.com/sirupsen/logrus"
	gossh "golang.org/x/crypto/ssh"
)

// WindowsHostMode uses a configured local login and fresh API authorization.
// Command execution remains unavailable until the Windows session phase.
type WindowsHostMode struct {
	username    string
	authorize   keyauth.Authorize
	credentials func() (device, token string)
	authTimeout time.Duration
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

func (*WindowsHostMode) DisableNetworkProxy() bool       { return true }
func (*WindowsHostMode) AllowSessionRequest(string) bool { return false }

func (m *WindowsHostMode) Serve(agent *Agent) {
	m.authorize = func(ctx context.Context, req *models.PublicKeyAuthRequest, token string) (*models.PublicKeyAuthResponse, error) {
		return client.AuthPublicKeyWithContext(ctx, agent.cli, req, token)
	}
	m.credentials = func() (string, string) { auth := agent.auth(); return auth.Name, auth.Token }
	agent.server = server.NewServer(m, &server.Config{
		PrivateKey: agent.config.PrivateKey, KeepAliveInterval: agent.config.KeepAliveInterval,
		Features: server.NoFeature, PublicKeyOnly: true, DisableForwarding: true,
	})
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

var errWindowsSessionsUnavailable = errors.New("Windows command execution is not yet available")

func (*WindowsHostMode) Shell(gliderssh.Session) error   { return errWindowsSessionsUnavailable }
func (*WindowsHostMode) Heredoc(gliderssh.Session) error { return errWindowsSessionsUnavailable }
func (*WindowsHostMode) Exec(gliderssh.Session) error    { return errWindowsSessionsUnavailable }

var _ Mode = (*WindowsHostMode)(nil)
