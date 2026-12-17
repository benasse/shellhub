package windowshost

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	gliderssh "github.com/gliderlabs/ssh"
	"github.com/shellhub-io/shellhub/agent/pkg/keygen"
	"github.com/shellhub-io/shellhub/agent/server"
	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/sys/windows"
)

func TestMain(m *testing.M) {
	prefix := "-" + ConsoleInterruptFlag + "="
	if len(os.Args) == 2 && strings.HasPrefix(os.Args[1], prefix) {
		value, err := strconv.ParseUint(strings.TrimPrefix(os.Args[1], prefix), 10, 32)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := InterruptConsole(uint32(value)); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type testMode struct {
	*Sessioner
	key gossh.PublicKey
}

func (*testMode) Password(gliderssh.Context, string, string) bool { return false }
func (m *testMode) PublicKey(_ gliderssh.Context, name string, key gliderssh.PublicKey) bool {
	return name == m.username && bytes.Equal(key.Marshal(), m.key.Marshal())
}
func (*testMode) AllocatePty(ctx gliderssh.Context, session gliderssh.Session, pty gliderssh.Pty) (func() error, error) {
	return gliderssh.AllocatePtyHandler(ctx, session, pty)
}
func (*testMode) AllowSessionRequest(kind string) bool {
	return kind == "exec" || kind == "shell" || kind == "subsystem"
}

func fixture(t *testing.T) (*gossh.Client, string) {
	t.Helper()
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(current.Username, `\`)
	name := parts[len(parts)-1]
	sessions, err := NewSessioner(name)
	if err != nil {
		t.Fatal(err)
	}
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "host.key")
	if err := keygen.GeneratePrivateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	hostPrivate, err := keygen.ReadPrivateKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := gossh.NewSignerFromKey(hostPrivate)
	if err != nil {
		t.Fatal(err)
	}
	sshd := server.NewServer(&testMode{Sessioner: sessions, key: signer.PublicKey()}, &server.Config{PrivateKey: keyPath, PublicKeyOnly: true, RestrictSessions: true, Features: server.LocalPortForwardFeature})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go sshd.HandleConn(conn)
		}
	}()
	client, err := gossh.Dial("tcp", listener.Addr().String(), &gossh.ClientConfig{User: name, Auth: []gossh.AuthMethod{gossh.PublicKeys(signer)}, HostKeyCallback: gossh.FixedHostKey(hostSigner.PublicKey()), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client, name
}

func newSession(t *testing.T, client *gossh.Client) *gossh.Session {
	t.Helper()
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var status *gossh.ExitError
	if errors.As(err, &status) {
		return status.ExitStatus()
	}
	return -1
}

func waitSession(t *testing.T, session *gossh.Session) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- session.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(15 * time.Second):
		_ = session.Close()
		t.Fatal("session did not terminate")
		return nil
	}
}

func TestWindowsSessionStreamsUnicodeAndExitCode(t *testing.T) {
	client, _ := fixture(t)
	session := newSession(t, client)
	var stdout, stderr bytes.Buffer
	session.Stdout, session.Stderr = &stdout, &stderr
	if err := session.Start(`[Console]::Out.Write('été 漢字 🙂'); [Console]::Error.Write('échec'); exit 37`); err != nil {
		t.Fatal(err)
	}
	if code := exitCode(waitSession(t, session)); code != 37 {
		t.Fatalf("exit code %d, stderr=%s", code, stderr.String())
	}
	if stdout.String() != "été 漢字 🙂" || stderr.String() != "échec" {
		t.Fatalf("streams: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func TestWindowsSessionStdinAndNativeExit(t *testing.T) {
	client, _ := fixture(t)
	session := newSession(t, client)
	session.Stdin = strings.NewReader("entrée UTF8 漢字\n")
	output, err := session.Output(`[Console]::Out.Write([Console]::In.ReadToEnd()); & "$env:SystemRoot\System32\cmd.exe" /d /c exit 23`)
	if exitCode(err) != 23 || string(output) != "entrée UTF8 漢字\n" {
		t.Fatalf("output=%q code=%d err=%v", output, exitCode(err), err)
	}
}

func TestWindowsSessionDoesNotWaitForStdinEOF(t *testing.T) {
	client, _ := fixture(t)
	session := newSession(t, client)
	input, err := session.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	if err := session.Start("exit 9"); err != nil {
		t.Fatal(err)
	}
	if code := exitCode(waitSession(t, session)); code != 9 {
		t.Fatalf("exit code %d", code)
	}
}

func TestWindowsSessionHeredocAndPowerShellError(t *testing.T) {
	client, _ := fixture(t)
	session := newSession(t, client)
	var output bytes.Buffer
	session.Stdout = &output
	session.Stdin = strings.NewReader("Write-Output 'script été'; exit 11\n")
	if err := session.Shell(); err != nil {
		t.Fatal(err)
	}
	if code := exitCode(waitSession(t, session)); code != 11 || !strings.Contains(output.String(), "script été") {
		t.Fatalf("output=%q code=%d", output.String(), code)
	}
	errorSession := newSession(t, client)
	if _, err := errorSession.CombinedOutput("throw 'failure expected by test'"); exitCode(err) != 1 {
		t.Fatalf("PowerShell error returned %v", err)
	}
}

func TestWindowsSessionBurstIsNotTruncated(t *testing.T) {
	client, _ := fixture(t)
	plainSession := newSession(t, client)
	output, err := plainSession.Output("[Console]::Out.Write(('x' * 262144))")
	if err != nil || len(output) != 262144 {
		t.Fatalf("non-PTY burst: bytes=%d err=%v", len(output), err)
	}
	terminalSession := newSession(t, client)
	if err := terminalSession.RequestPty("xterm-256color", 24, 80, nil); err != nil {
		t.Fatal(err)
	}
	output, err = terminalSession.Output("for ($i=0; $i -lt 512; $i++) { [Console]::WriteLine(('ROW_{0:D4}_' -f $i) + ('x' * 60)) }")
	if err != nil {
		t.Fatal(err)
	}
	plain := plainTTY(string(output))
	for i := 0; i < 512; i++ {
		marker := fmt.Sprintf("ROW_%04d_", i) + strings.Repeat("x", 60)
		if !strings.Contains(plain, marker) {
			t.Fatalf("PTY burst lost row %d", i)
		}
	}
}

type safeOutput struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (o *safeOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.data.Write(p)
}
func (o *safeOutput) text() string { o.mu.Lock(); defer o.mu.Unlock(); return o.data.String() }

var ansi = regexp.MustCompile("\x1b\\[[0-?]*[ -/]*[@-~]")

var osc = regexp.MustCompile("\x1b\\][^\x07\x1b]*(?:\x07|\x1b\\\\)")

func plainTTY(text string) string { return ansi.ReplaceAllString(osc.ReplaceAllString(text, ""), "") }

func awaitLine(t *testing.T, output *safeOutput, expected string) {
	t.Helper()
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		plain := plainTTY(output.text())
		for _, line := range strings.Split(strings.ReplaceAll(plain, "\r", ""), "\n") {
			if strings.TrimSpace(line) == expected {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("missing output line %q in %q", expected, output.text())
}

func TestWindowsSessionConPTYResize(t *testing.T) {
	client, _ := fixture(t)
	session := newSession(t, client)
	var output safeOutput
	session.Stdout = &output
	if err := session.RequestPty("xterm-256color", 24, 80, nil); err != nil {
		t.Fatal(err)
	}
	if err := session.Start(`Write-Output 'RESIZE_READY'; for ($i=0; $i -lt 100 -and [Console]::WindowWidth -ne 100; $i++) { Start-Sleep -Milliseconds 50 }; Write-Output ('SIZE=' + [Console]::WindowWidth + 'x' + [Console]::WindowHeight)`); err != nil {
		t.Fatal(err)
	}
	awaitLine(t, &output, "RESIZE_READY")
	if err := session.WindowChange(40, 100); err != nil {
		t.Fatal(err)
	}
	if err := waitSession(t, session); err != nil {
		t.Fatal(err)
	}
	awaitLine(t, &output, "SIZE=100x40")
}

func awaitNewPrompt(t *testing.T, output *safeOutput, offset int) {
	t.Helper()
	prompt := regexp.MustCompile("PS [^\r\n]*> ")
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		text := output.text()
		if len(text) > offset && prompt.MatchString(plainTTY(text[offset:])) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("PowerShell did not return to its prompt after Ctrl+C: %q", output.text())
}

func TestWindowsSessionConPTYInteractiveCtrlC(t *testing.T) {
	client, _ := fixture(t)
	for _, signal := range []bool{false, true} {
		session := newSession(t, client)
		var output safeOutput
		session.Stdout, session.Stderr = &output, &output
		input, err := session.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := session.RequestPty("xterm-256color", 24, 100, nil); err != nil {
			t.Fatal(err)
		}
		if err := session.Shell(); err != nil {
			t.Fatal(err)
		}
		_, _ = input.Write([]byte("Write-Output 'CTRL_READY'; Start-Sleep -Seconds 60\r\n"))
		awaitLine(t, &output, "CTRL_READY")
		beforeInterrupt := len(output.text())
		if signal {
			if err := session.Signal(gossh.SIGINT); err != nil {
				t.Fatal(err)
			}
		} else {
			_, _ = input.Write([]byte{3})
		}
		awaitNewPrompt(t, &output, beforeInterrupt)
		_, _ = input.Write([]byte("Write-Output 'RESUMED_été'; exit 0\r\n"))
		if err := waitSession(t, session); err != nil {
			t.Fatal(err)
		}
		awaitLine(t, &output, "RESUMED_été")
		_ = input.Close()
	}
}

func TestWindowsSessionParallelChannels(t *testing.T) {
	client, _ := fixture(t)
	errors := make(chan error, 4)
	for i := 0; i < 4; i++ {
		go func(i int) {
			session, err := client.NewSession()
			if err != nil {
				errors <- err
				return
			}
			defer session.Close()
			marker := fmt.Sprintf("CHANNEL_%d_été", i)
			if i >= 2 {
				if err := session.RequestPty("xterm", 24+i, 80+i, nil); err != nil {
					errors <- err
					return
				}
			}
			var output bytes.Buffer
			session.Stdout = &output
			if i == 0 {
				session.Stdin = strings.NewReader("Write-Output '" + marker + "'; exit 0\n")
				err = session.Shell()
			} else {
				err = session.Start("Start-Sleep -Milliseconds 200; Write-Output '" + marker + "'")
			}
			if err == nil {
				err = session.Wait()
			}
			if err == nil && !strings.Contains(output.String(), marker) {
				err = fmt.Errorf("missing marker %d: %q", i, output.String())
			}
			errors <- err
		}(i)
	}
	for i := 0; i < 4; i++ {
		select {
		case err := <-errors:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("parallel sessions did not finish")
		}
	}
}

const childScript = `$psi = New-Object Diagnostics.ProcessStartInfo; $psi.FileName = "$PSHOME\powershell.exe"; $psi.Arguments = '-NoLogo -NoProfile -NonInteractive -Command "Start-Sleep -Seconds 60"'; $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true; $child = [Diagnostics.Process]::Start($psi); Write-Output ('CHILD=' + $child.Id); `

func childPID(t *testing.T, output *safeOutput) uint32 {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		match := regexp.MustCompile(`CHILD=(\d+)`).FindStringSubmatch(output.text())
		if len(match) == 2 {
			value, _ := strconv.ParseUint(match[1], 10, 32)
			return uint32(value)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no child PID in %q", output.text())
	return 0
}

func TestWindowsSessionJobKillsDescendantsOnChannelDisconnect(t *testing.T) {
	client, _ := fixture(t)
	session := newSession(t, client)
	var output safeOutput
	session.Stdout = &output
	if err := session.Start(childScript + "Start-Sleep -Seconds 60"); err != nil {
		t.Fatal(err)
	}
	pid := childPID(t, &output)
	process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(process)
	_ = session.Close()
	status, err := windows.WaitForSingleObject(process, 5000)
	if err != nil || status != windows.WAIT_OBJECT_0 {
		t.Fatalf("child %d survived channel disconnect: status=%d err=%v", pid, status, err)
	}
	// The underlying SSH connection remains usable after that single channel closes.
	if _, err := newSession(t, client).Output("Write-Output 'still-connected'"); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsSessionJobKillsBackgroundOnNormalExit(t *testing.T) {
	client, _ := fixture(t)
	session := newSession(t, client)
	var output safeOutput
	session.Stdout = &output
	if err := session.Start(childScript + "exit 0"); err != nil {
		t.Fatal(err)
	}
	if err := waitSession(t, session); err != nil {
		t.Fatal(err)
	}
	pid := childPID(t, &output)
	process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(process)
	status, err := windows.WaitForSingleObject(process, 5000)
	if err != nil || status != windows.WAIT_OBJECT_0 {
		t.Fatalf("background child %d survived normal exit", pid)
	}
}

func TestWindowsSessionNonPTYInterrupt(t *testing.T) {
	client, _ := fixture(t)
	session := newSession(t, client)
	var output safeOutput
	session.Stdout = &output
	if err := session.Start("Write-Output 'INT_READY'; Start-Sleep -Seconds 60"); err != nil {
		t.Fatal(err)
	}
	awaitLine(t, &output, "INT_READY")
	if err := session.Signal(gossh.SIGINT); err != nil {
		t.Fatal(err)
	}
	if code := exitCode(waitSession(t, session)); code != 130 {
		t.Fatalf("SIGINT exit code %d", code)
	}
}

func TestWindowsSessionRefusesDifferentIdentity(t *testing.T) {
	if _, err := NewSessioner("SYSTEM"); err == nil {
		t.Fatal("mismatched SYSTEM account accepted")
	}
}

func TestWindowsSessionEncodedCommand(t *testing.T) {
	client, _ := fixture(t)
	session := newSession(t, client)
	inner := encode(utf8Setup + `[Console]::Out.Write('encoded été 漢字'); exit 17`)
	output, err := session.Output(`& "$PSHOME\powershell.exe" -NoLogo -NoProfile -NonInteractive -EncodedCommand ` + inner)
	if exitCode(err) != 17 || string(output) != "encoded été 漢字" {
		t.Fatalf("encoded command output=%q code=%d err=%v", output, exitCode(err), err)
	}
}

func TestWindowsSessionProfileIdentityAndEnvironment(t *testing.T) {
	t.Setenv("SHELLHUB_TEST_SECRET", "test-value-that-must-not-reach-session")
	client, _ := fixture(t)
	session := newSession(t, client)
	if err := session.Setenv("USERPROFILE", `C:\Windows\System32\config\systemprofile`); err != nil {
		t.Fatal(err)
	}
	if err := session.Setenv("PATH", "client-path-must-not-be-used"); err != nil {
		t.Fatal(err)
	}
	output, err := session.Output(`[pscustomobject]@{ SID=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value; Profile=$env:USERPROFILE; Temp=$env:TEMP; SecretPresent=(Test-Path Env:SHELLHUB_TEST_SECRET); Path=$env:PATH } | ConvertTo-Json -Compress`)
	if err != nil {
		t.Fatal(err)
	}
	var environment struct {
		SID, Profile, Temp, Path string
		SecretPresent            bool
	}
	if err := json.Unmarshal(output, &environment); err != nil {
		t.Fatalf("environment JSON: %v: %q", err, output)
	}
	token := windows.GetCurrentProcessToken()
	current, err := token.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	profile, err := token.GetUserProfileDirectory()
	if err != nil {
		t.Fatal(err)
	}
	if environment.SID != current.User.Sid.String() || environment.SID == "S-1-5-18" || !strings.EqualFold(environment.Profile, profile) || !strings.HasPrefix(strings.ToLower(environment.Temp), strings.ToLower(profile)) || environment.SecretPresent || environment.Path == "client-path-must-not-be-used" {
		t.Fatalf("session environment violated identity or isolation policy: %+v", environment)
	}
}
