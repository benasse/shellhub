package agentd

import (
	"errors"
	gliderssh "github.com/gliderlabs/ssh"
	"github.com/shellhub-io/shellhub/agent/pkg/sysinfo"
	"github.com/shellhub-io/shellhub/agent/server"
)

// WindowsHostMode registers the native Windows host over the common transport.
// Phase 1 deliberately refuses every SSH authentication until the dedicated
// account and key validation are implemented and qualified in phase 2.
type WindowsHostMode struct{}

func (*WindowsHostMode) GetInfo() (*Info, error) {
	release, err := sysinfo.WindowsRelease()
	if err != nil {
		return nil, err
	}
	return &Info{ID: release.ID, Name: release.Name}, nil
}

func (*WindowsHostMode) DisableNetworkProxy() bool { return true }

func (m *WindowsHostMode) Serve(agent *Agent) {
	agent.server = server.NewServer(m, &server.Config{
		PrivateKey:        agent.config.PrivateKey,
		KeepAliveInterval: agent.config.KeepAliveInterval,
		Features:          server.NoFeature,
	})
}

func (*WindowsHostMode) Password(gliderssh.Context, string, string) bool               { return false }
func (*WindowsHostMode) PublicKey(gliderssh.Context, string, gliderssh.PublicKey) bool { return false }

var errWindowsSessionsUnavailable = errors.New("Windows SSH sessions are not available in phase 1")

func (*WindowsHostMode) Shell(gliderssh.Session) error   { return errWindowsSessionsUnavailable }
func (*WindowsHostMode) Heredoc(gliderssh.Session) error { return errWindowsSessionsUnavailable }
func (*WindowsHostMode) Exec(gliderssh.Session) error    { return errWindowsSessionsUnavailable }

var _ Mode = (*WindowsHostMode)(nil)
