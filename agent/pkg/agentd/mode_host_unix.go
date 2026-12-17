//go:build !windows

package agentd

import (
	"github.com/shellhub-io/shellhub/agent/pkg/sysinfo"
	"github.com/shellhub-io/shellhub/agent/server"
	"github.com/shellhub-io/shellhub/agent/server/modes/host"
	log "github.com/sirupsen/logrus"
)

// HostMode is the Agent execution mode for `Host`.
//
// The host mode is the default mode one, and turns the host machine into a ShellHub's Agent. The host is
// responsible for the SSH server, authentication and authorization, `/etc/passwd`, `/etc/shadow`, and etc.
type HostMode struct{}

var _ Mode = new(HostMode)

// Serve attaches an SSH server that authenticates against the host's own user database.
func (m *HostMode) Serve(agent *Agent) {
	agent.server = server.NewServer(
		&host.Mode{
			Authenticator: *host.NewAuthenticator(agent.cli, agent.authData, agent.config.SingleUserPassword, &agent.authData.Name),
			Sessioner:     *host.NewSessioner(&agent.authData.Name, agent.config.SFTPServerCommand),
		},
		&server.Config{
			PrivateKey:        agent.config.PrivateKey,
			KeepAliveInterval: agent.config.KeepAliveInterval,
			Features:          server.LocalPortForwardFeature,
		},
	)
}

// GetInfo reports the host's distribution, read from its os-release file. It never returns an
// error: an os-release file it cannot read is logged and the generic Linux identity reported.
func (m *HostMode) GetInfo() (*Info, error) {
	osrelease, err := sysinfo.GetOSRelease()
	if err != nil {
		log.WithError(err).Warn("failed to read the os-release file, reporting a generic Linux distribution")
	}

	return &Info{
		ID:   osrelease.ID,
		Name: osrelease.Name,
	}, nil
}
