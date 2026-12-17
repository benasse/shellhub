//go:build !windows

package host

import (
	gliderssh "github.com/gliderlabs/ssh"
	log "github.com/sirupsen/logrus"
)

// AllocatePty provides the host terminal capability without coupling the SSH server to Unix host mode.
func (*Mode) AllocatePty(ctx gliderssh.Context, sess gliderssh.Session, pty gliderssh.Pty) (func() error, error) {
	closer, err := gliderssh.AllocatePtyHandler(ctx, sess, pty)
	if err != nil {
		entry := log.WithError(err)
		if hint := PtyFailureHint(err); hint != "" {
			entry = entry.WithField("hint", hint)
		}
		entry.Error("failed to allocate a pty")
	}
	return closer, err
}
