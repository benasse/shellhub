//go:build !windows

package host

import (
	"context"

	gliderssh "github.com/gliderlabs/ssh"
	"github.com/shellhub-io/shellhub/agent/pkg/osauth"
	"github.com/shellhub-io/shellhub/agent/server/modes"
	"github.com/shellhub-io/shellhub/agent/server/modes/keyauth"
	"github.com/shellhub-io/shellhub/pkg/api/client"
	"github.com/shellhub-io/shellhub/pkg/models"
	log "github.com/sirupsen/logrus"
	gossh "golang.org/x/crypto/ssh"
)

var _ modes.Authenticator = (*Authenticator)(nil)

// Authenticator implements the Authenticator interface when the server is running in host mode.
type Authenticator struct {
	api                client.Client
	authData           *models.DeviceAuthResponse
	singleUserPassword string
	deviceName         *string
}

// NewAuthenticator creates a new instance of Authenticator for the host mode.
// It receives the api client to perform requests to the ShellHub's API, the authentication data received by the agent
// when started the communication between it and the agent, the singleUserPassword, what indicates is is running at
// this mode and the deviceName.
//
// The deviceName is a pointer to a string because when the server is created, we don't know the device name yet, that
// is set later.
func NewAuthenticator(api client.Client, authData *models.DeviceAuthResponse, singleUserPassword string, deviceName *string) *Authenticator {
	return &Authenticator{
		api:                api,
		authData:           authData,
		singleUserPassword: singleUserPassword,
		deviceName:         deviceName,
	}
}

// Password handles the server's SSH password authentication when server is running in host mode.
func (a *Authenticator) Password(ctx gliderssh.Context, _ string, pass string) bool {
	log := log.WithFields(log.Fields{
		"user": ctx.User(),
	})
	var ok bool

	if a.singleUserPassword == "" {
		ok = osauth.AuthUser(ctx.User(), pass)
	} else {
		ok = osauth.VerifyPasswordHash(a.singleUserPassword, pass)
	}

	if ok {
		log.Info("Using password authentication")
	} else {
		log.Info("Failed to authenticate using password")
	}

	return ok
}

// PublicKey handles the server's SSH public key authentication when server is running in host mode.
func (a *Authenticator) PublicKey(ctx gliderssh.Context, _ string, key gliderssh.PublicKey) bool {
	if _, err := osauth.LookupUser(ctx.User()); err != nil {
		return false
	}

	if osauth.AccountExpired(ctx.User()) {
		return false
	}

	if key == nil || a.authData == nil || a.deviceName == nil {
		return false
	}
	err := keyauth.Verify(context.Background(), func(_ context.Context, req *models.PublicKeyAuthRequest, token string) (*models.PublicKeyAuthResponse, error) {
		return a.api.AuthPublicKey(req, token)
	}, ctx.User(), *a.deviceName, a.authData.Token, key)
	entry := log.WithFields(log.Fields{"container": *a.deviceName, "username": ctx.User(), "fingerprint": gossh.FingerprintLegacyMD5(key)})
	if err != nil {
		entry.WithError(err).Error("failed to authenticate the user via public key")
		return false
	}
	entry.Info("using public key authentication")
	return true
}
