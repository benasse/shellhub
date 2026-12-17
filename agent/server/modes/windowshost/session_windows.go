// Package windowshost runs PowerShell under the agent's dedicated Windows identity.
package windowshost

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf16"

	gliderssh "github.com/gliderlabs/ssh"
	"github.com/shellhub-io/shellhub/agent/server/modes"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/windows"
)

// Sessioner runs SSH sessions under the dedicated local Windows identity.
type Sessioner struct{ username, profile, shell string }

// NewSessioner validates the dedicated local account and its PowerShell environment.
func NewSessioner(username string) (*Sessioner, error) {
	profile, err := sessionIdentity(username)
	if err != nil {
		return nil, err
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	shell := filepath.Join(system, `WindowsPowerShell\v1.0\powershell.exe`)
	if _, err := os.Stat(shell); err != nil {
		return nil, err
	}
	return &Sessioner{username: username, profile: profile, shell: shell}, nil
}

func encode(script string) string {
	units := utf16.Encode([]rune(script))
	data := make([]byte, len(units)*2)
	for i, unit := range units {
		binary.LittleEndian.PutUint16(data[i*2:], unit)
	}
	return base64.StdEncoding.EncodeToString(data)
}

const utf8Setup = `$ProgressPreference = 'SilentlyContinue'; $utf8 = [Text.UTF8Encoding]::new($false); [Console]::InputEncoding = $utf8; [Console]::OutputEncoding = $utf8; $OutputEncoding = $utf8;`

const consoleSetup = `Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class ShellHubConsoleControl { [DllImport("kernel32.dll", SetLastError=true)] public static extern bool SetConsoleCtrlHandler(IntPtr handler, bool add); }' -ErrorAction Stop; if (-not [ShellHubConsoleControl]::SetConsoleCtrlHandler([IntPtr]::Zero, $false)) { throw 'Windows console control initialization failed' };`

func commandScript(raw string, stdinScript, console bool) string {
	script := utf8Setup
	if console {
		script += consoleSetup
	}
	script += "$global:LASTEXITCODE = $null; "
	if stdinScript {
		script += "$reader = [IO.StreamReader]::new([Console]::OpenStandardInput(), [Text.Encoding]::UTF8); $code = $reader.ReadToEnd(); $reader.Dispose(); "
	} else {
		script += "$code = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('" + encode(raw) + "')); "
	}
	return script + "& ([ScriptBlock]::Create($code)); $ok = $?; if ($null -ne $global:LASTEXITCODE) { exit $global:LASTEXITCODE }; if (-not $ok) { exit 1 }; exit 0"
}

// Shell runs an interactive terminal or reads a script from standard input.
func (s *Sessioner) Shell(session gliderssh.Session) error { return s.run(session, true) }

// Heredoc runs a PowerShell script received on standard input.
func (s *Sessioner) Heredoc(session gliderssh.Session) error { return s.run(session, true) }

// Exec runs the SSH command with separate standard output and error streams.
func (s *Sessioner) Exec(session gliderssh.Session) error { return s.run(session, false) }

func (s *Sessioner) environment() ([]string, error) {
	temp := filepath.Join(s.profile, `AppData\Local\Temp`)
	if err := os.MkdirAll(temp, 0o700); err != nil {
		return nil, err
	}
	var env []string
	for _, value := range os.Environ() {
		name, _, _ := strings.Cut(value, "=")
		upper := strings.ToUpper(name)
		if strings.HasPrefix(upper, "SHELLHUB_") || upper == "USERPROFILE" || upper == "HOME" || upper == "TEMP" || upper == "TMP" {
			continue
		}
		env = append(env, value)
	}
	return append(env, "USERPROFILE="+s.profile, "HOME="+s.profile, "TEMP="+temp, "TMP="+temp), nil
}

func (s *Sessioner) run(session gliderssh.Session, shell bool) error {
	if session.User() != s.username {
		_ = session.Exit(1)
		return errors.New("Windows session login mismatch")
	}
	if _, err := sessionIdentity(s.username); err != nil {
		_ = session.Exit(1)
		return err
	}
	pty, _, hasPty := session.Pty()
	args := []string{"-NoLogo", "-NoProfile", "-OutputFormat", "Text"}
	if shell && hasPty {
		args = append(args, "-NoExit", "-EncodedCommand", encode(utf8Setup+consoleSetup))
	} else {
		if !hasPty {
			args = append(args, "-NonInteractive")
		}
		args = append(args, "-EncodedCommand", encode(commandScript(session.RawCommand(), shell, hasPty)))
	}
	cmd := exec.Command(s.shell, args...)
	cmd.Dir = s.profile
	var err error
	cmd.Env, err = s.environment()
	if err != nil {
		_ = session.Exit(1)
		return err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_SUSPENDED, HideWindow: true}
	var terminal *gliderssh.Pty
	var input io.WriteCloser
	if hasPty {
		terminal = &pty
	} else {
		cmd.SysProcAttr.CreationFlags |= windows.CREATE_NO_WINDOW
		cmd.Stdout, cmd.Stderr = session, session.Stderr()
		cmd.WaitDelay = 5 * time.Second
		input, err = cmd.StdinPipe()
		if err != nil {
			_ = session.Exit(1)
			return err
		}
		defer input.Close()
	}
	job, err := startInJob(cmd, terminal)
	if err != nil {
		if cmd.Process != nil && terminal == nil {
			_ = cmd.Wait()
		}
		_ = session.Exit(1)
		return err
	}
	defer job.close()
	entry := log.WithFields(log.Fields{"username": s.username, "pty": hasPty, "pid": cmd.Process.Pid})
	interrupt := func() error {
		entry.Info("Windows console interrupt requested")
		err := consoleInterrupt(session.Context(), cmd.Process.Pid)
		if err != nil {
			entry.WithError(err).Warn("Windows console interrupt failed")
		}
		return err
	}
	if terminal != nil {
		session.Context().SetValue(modes.PtyInterruptKey{}, interrupt)
	}
	if input != nil {
		go func() { _, _ = io.Copy(input, session); _ = input.Close() }()
	}

	entry.Info("Windows session started")
	finished := make(chan struct{})
	signals := make(chan gliderssh.Signal, 16)
	breaks := make(chan bool, 4)
	session.Signals(signals)
	session.Break(breaks)
	var interrupted atomic.Uint32
	go func() {
		for {
			select {
			case <-session.Context().Done():
				_ = job.kill(1)
				return
			case <-finished:
				return
			case signal := <-signals:
				switch signal {
				case gliderssh.SIGINT:
					if terminal != nil {
						_ = interrupt()
					} else {
						interrupted.Store(130)
						_ = job.kill(130)
					}
				case gliderssh.SIGTERM:
					interrupted.Store(143)
					_ = job.kill(143)
				case gliderssh.SIGKILL:
					interrupted.Store(137)
					_ = job.kill(137)
				}
			case <-breaks:
				if terminal != nil {
					_ = interrupt()
				} else {
					interrupted.Store(130)
					_ = job.kill(130)
				}
			}
		}
	}()
	code, waitErr := job.wait()
	_ = job.kill(1)
	if terminal == nil {
		_ = cmd.Wait()
	} else {
		_ = terminal.Close()
	}
	close(finished)
	session.Signals(nil)
	session.Break(nil)
	if signalCode := interrupted.Load(); signalCode != 0 {
		code = int(signalCode)
	}
	entry.WithField("exit_code", code).Info("Windows session ended")
	_ = session.Exit(code)
	return waitErr
}
