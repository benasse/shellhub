package windowshost

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// ConsoleInterruptFlag selects the isolated console interrupt helper.
const ConsoleInterruptFlag = "windowshost-console-interrupt"

// InterruptConsole runs in a short-lived copy of the same executable. Console
// attachment is process-global on Windows, so doing this in the agent would
// mix up concurrent sessions. No extra executable is installed.
func InterruptConsole(pid uint32) error {
	if pid == 0 {
		return fmt.Errorf("invalid console process")
	}
	kernel := windows.NewLazySystemDLL("kernel32.dll")
	_, _, _ = kernel.NewProc("FreeConsole").Call()
	ok, _, err := kernel.NewProc("AttachConsole").Call(uintptr(pid))
	if ok == 0 {
		return fmt.Errorf("attach session console: %w", err)
	}
	defer kernel.NewProc("FreeConsole").Call()
	ok, _, err = kernel.NewProc("SetConsoleCtrlHandler").Call(0, 1)
	if ok == 0 {
		return fmt.Errorf("protect console interrupt helper: %w", err)
	}
	ok, _, err = kernel.NewProc("GenerateConsoleCtrlEvent").Call(0, 0)
	if ok == 0 {
		return fmt.Errorf("signal session console: %w", err)
	}
	return nil
}

func consoleInterrupt(ctx context.Context, pid int) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	bounded, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(bounded, executable, "-"+ConsoleInterruptFlag+"="+strconv.Itoa(pid))
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_SUSPENDED, HideWindow: true}
	var diagnostic bytes.Buffer
	cmd.Stdout, cmd.Stderr = io.Discard, &diagnostic
	helper, err := startInJob(cmd, nil)
	if err != nil {
		if cmd.Process != nil {
			_ = cmd.Wait()
		}
		return err
	}
	defer helper.close()
	finished := make(chan struct{})
	go func() {
		select {
		case <-bounded.Done():
			_ = helper.kill(1)
		case <-finished:
		}
	}()
	status, waitErr := helper.wait()
	close(finished)
	_ = helper.kill(1)
	runErr := cmd.Wait()
	if waitErr != nil {
		return waitErr
	}
	if runErr != nil || status != 0 {
		return fmt.Errorf("console interrupt helper failed (%d): %v: %s", status, runErr, strings.TrimSpace(diagnostic.String()))
	}
	return nil
}
