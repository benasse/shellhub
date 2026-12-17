package windowshost

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/sys/windows"
)

func sftpPath(local string) string { return "/" + filepath.ToSlash(local) }

func TestWindowsSFTPRejectsTerminalAndUnknownSubsystem(t *testing.T) {
	client, _ := fixture(t)
	unknown := newSession(t, client)
	if err := unknown.RequestSubsystem("unknown-test"); err == nil {
		t.Fatal("unknown subsystem accepted")
	}
	session := newSession(t, client)
	output, err := session.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := session.RequestPty("xterm", 24, 80, nil); err != nil {
		t.Fatal(err)
	}
	if err := session.RequestSubsystem("sftp"); err != nil {
		t.Fatal(err)
	}
	// x/crypto/ssh.Session.Wait does not support RequestSubsystem alone.
	// A refused SFTP channel must close promptly without sending its version.
	closed := make(chan error, 1)
	go func() {
		data, err := io.ReadAll(output)
		if len(data) != 0 {
			err = fmt.Errorf("SFTP with PTY sent %d bytes", len(data))
		}
		closed <- err
	}()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SFTP with PTY did not close")
	}
}

func TestWindowsSFTPFilesAndPaths(t *testing.T) {
	ssh, name := fixture(t)
	client, err := sftp.NewClient(ssh)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	profile, err := sessionIdentity(name)
	if err != nil {
		t.Fatal(err)
	}
	cwd, err := client.Getwd()
	if err != nil || !strings.EqualFold(cwd, sftpPath(profile)) {
		t.Fatalf("cwd=%q: %v", cwd, err)
	}
	drives, err := client.ReadDir("/")
	if err != nil || len(drives) == 0 {
		t.Fatalf("drive listing: %v", err)
	}
	base := sftpPath(t.TempDir())
	dir := base + "/dossier été 漢字"
	if err := client.Mkdir(dir); err != nil {
		t.Fatal(err)
	}
	path := dir + "/fichier espace 🙂.bin"
	f, err := client.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte{0, 1, 255, 13, 10, 128, 0}
	if _, err := f.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := client.Rename(path, dir+"/renommé.bin"); err != nil {
		t.Fatal(err)
	}
	path = dir + "/renommé.bin"
	info, err := client.Stat(path)
	if err != nil || info.Size() != int64(len(data)) {
		t.Fatalf("stat: %v %v", info, err)
	}
	entries, err := client.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "renommé.bin" {
		t.Fatalf("listing: %v %v", entries, err)
	}
	f, err = client.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("binary roundtrip: %x %v", got, err)
	}
	if err := client.Truncate(path, 3); err != nil {
		t.Fatal(err)
	}
	stamp := time.Date(2026, 1, 2, 3, 4, 6, 0, time.UTC)
	if err := client.Chtimes(path, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	info, err = client.Stat(path)
	if err != nil || info.Size() != 3 || !info.ModTime().Equal(stamp) {
		t.Fatalf("attributes: %v %v", info, err)
	}
	if err := client.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("missing path: %v", err)
	}
	if err := client.RemoveDirectory(dir); err != nil {
		t.Fatal(err)
	}
	// Relative paths must start in this account's profile, without os.Chdir.
	rel := fmt.Sprintf("shellhub-sftp-test-%d", time.Now().UnixNano())
	if err := client.Mkdir(rel); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(filepath.Join(profile, rel)) })
	if _, err := os.Stat(filepath.Join(profile, rel)); err != nil {
		t.Fatal(err)
	}
	if err := client.RemoveDirectory(rel); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsSFTPLargeTransferAndParallelChannels(t *testing.T) {
	ssh, _ := fixture(t)
	a, err := sftp.NewClient(ssh)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := sftp.NewClient(ssh)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	file := sftpPath(filepath.Join(t.TempDir(), "large.bin"))
	out, err := a.Create(file)
	if err != nil {
		t.Fatal(err)
	}
	block := make([]byte, 1024*1024)
	for i := range block {
		block[i] = byte(i*31 + i/251)
	}
	want := sha256.New()
	for range 64 {
		if _, err := out.Write(block); err != nil {
			t.Fatal(err)
		}
		_, _ = want.Write(block)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	in, err := b.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	got := sha256.New()
	n, err := io.Copy(got, in)
	_ = in.Close()
	if err != nil || n != 64*1024*1024 || !bytes.Equal(got.Sum(nil), want.Sum(nil)) {
		t.Fatalf("64 MiB SHA256 mismatch: bytes=%d error=%v", n, err)
	}
	// Closing one subsystem must not cancel another channel on the connection.
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Stat(file); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsSFTPEnforcesNTFS(t *testing.T) {
	ssh, _ := fixture(t)
	client, err := sftp.NewClient(ssh)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	file := filepath.Join(t.TempDir(), "denied.bin")
	if err := os.WriteFile(file, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(D;;FRFW;;;" + user.User.Sid.String() + ")(A;;FA;;;SY)(A;;FA;;;BA)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(file, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	// The native operation and the SFTP operation must both refuse access,
	// despite membership in Administrators. No ACL bypass or ownership takeover.
	if f, err := os.Open(file); err == nil {
		f.Close()
		t.Fatal("native ACL unexpectedly permits reading")
	} else if !os.IsPermission(err) {
		t.Fatalf("native read denial: %v", err)
	}
	if f, err := client.Open(sftpPath(file)); err == nil {
		f.Close()
		t.Fatal("SFTP bypassed read ACL")
	} else if !sftpAccessDenied(err) {
		t.Fatalf("read denial: %v", err)
	}
	if f, err := client.OpenFile(sftpPath(file), os.O_WRONLY); err == nil {
		f.Close()
		t.Fatal("SFTP bypassed write ACL")
	} else if !sftpAccessDenied(err) {
		t.Fatalf("write denial: %v", err)
	}
}

func sftpAccessDenied(err error) bool {
	// pkg/sftp v1.13.13 maps Windows ERROR_ACCESS_DENIED to SSH_FX_FAILURE,
	// rather than SSH_FX_PERMISSION_DENIED. The native ACL check above verifies
	// the cause independently; either wire status must refuse the operation.
	var status *sftp.StatusError
	return os.IsPermission(err) || errors.As(err, &status) && status.FxCode() == sftp.ErrSSHFxFailure
}
