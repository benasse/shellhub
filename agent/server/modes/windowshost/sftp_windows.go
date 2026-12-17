package windowshost

import (
	"errors"
	"io"

	gliderssh "github.com/gliderlabs/ssh"
	"github.com/pkg/sftp"
	log "github.com/sirupsen/logrus"
)

// SFTP serves files directly under the same dedicated token as PowerShell.
// Native Windows file operations enforce NTFS ACLs; there is no impersonation,
// external OpenSSH dependency or process-wide working-directory change.
func (s *Sessioner) SFTP(session gliderssh.Session) error {
	profile, err := sessionIdentity(s.username)
	if err != nil {
		_ = session.Exit(1)
		return err
	}
	if _, _, pty := session.Pty(); pty || session.Subsystem() != "sftp" {
		_ = session.Exit(1)
		return errors.New("Windows SFTP requires the sftp subsystem without a terminal")
	}
	server, err := sftp.NewServer(session,
		sftp.WithServerWorkingDirectory(profile),
		sftp.WindowsRootEnumeratesDrives(),
	)
	if err != nil {
		_ = session.Exit(1)
		return err
	}
	defer server.Close()
	entry := log.WithField("username", s.username)
	entry.Info("Windows SFTP session started")
	err = server.Serve()
	if errors.Is(err, io.EOF) {
		err = nil
	}
	code := 0
	if err != nil {
		code = 1
	}
	entry.WithField("exit_code", code).Info("Windows SFTP session closed")
	_ = session.Exit(code)
	return err
}
