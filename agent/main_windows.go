package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"time"

	"github.com/shellhub-io/shellhub/agent/pkg/agentd"
	"github.com/shellhub-io/shellhub/agent/server/modes/windowshost"
	"github.com/shellhub-io/shellhub/pkg/api/client"
	"github.com/shellhub-io/shellhub/pkg/models"
	log "github.com/sirupsen/logrus"
)

func main() {
	consolePID := flag.Uint(windowshost.ConsoleInterruptFlag, 0, "internal helper: signal the specified session console")
	check := flag.Bool("registration-check", false, "authorize, report enrollment and exit without serving SSH")
	timeout := flag.Duration("timeout", 45*time.Second, "authorization deadline for registration-check")
	version := flag.Bool("version", false, "print build version")
	flag.Parse()
	if *consolePID != 0 {
		if err := windowshost.InterruptConsole(uint32(*consolePID)); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *version {
		fmt.Println("ShellHub Agent Windows", AgentVersion)
		return
	}
	if err := runWindows(*check, *timeout); err != nil {
		log.WithError(err).Error("Windows agent stopped")
		os.Exit(1)
	}
}

func runWindows(check bool, timeout time.Duration) error {
	cfg, err := agentd.LoadWindowsConfig()
	if err != nil {
		return err
	}
	cfg.Version = AgentVersion
	if cfg.Version == "" {
		cfg.Version = "v0.25.1"
	}
	cfg.Platform = "native"
	if !cfg.HasNamespaceCredential() {
		return errors.New("SHELLHUB_TENANT_ID or provisioning key is required")
	}
	if cfg.SingleUserPassword != "" || cfg.SimpleUserPassword != "" {
		return errors.New("password authentication is unsupported on Windows")
	}
	mode := new(agentd.WindowsHostMode)
	if !check {
		mode, err = agentd.NewWindowsHostMode(cfg.WindowsUsername)
		if err != nil {
			return err
		}
		if err := mode.EnableSessions(); err != nil {
			return fmt.Errorf("prepare dedicated Windows sessions: %w", err)
		}
	}
	ag, err := agentd.NewAgentWithConfig(cfg, mode)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if check {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	if err := ag.Initialize(ctx); err != nil {
		return err
	}
	defer ag.Close()
	status, err := windowsEnrollmentStatus(ag)
	if err != nil {
		return fmt.Errorf("read enrollment status: %w", err)
	}
	log.WithFields(log.Fields{"status": status, "os": ag.Info.PrettyName, "arch": ag.Info.Arch, "transport_version": cfg.TransportVersion}).Info("Windows device registered")
	if check {
		return nil
	}
	log.Info("Starting outbound transport with dedicated Windows PowerShell sessions")
	return ag.Listen(ctx)
}

type enrollmentReporter interface {
	EnrollmentStatus() models.DeviceStatus
	DeviceStatus() (models.DeviceStatus, error)
}

// Older servers authorize devices but do not expose the optional status route.
// Missing status must not undo a successful authorization; authentication and
// transport failures, including unauthorized responses, remain fatal.
func windowsEnrollmentStatus(agent enrollmentReporter) (string, error) {
	if status := agent.EnrollmentStatus(); status != models.DeviceStatusEmpty {
		return string(status), nil
	}
	status, err := agent.DeviceStatus()
	if errors.Is(err, client.ErrNotFound) || errors.Is(err, client.ErrMethodNotAllowed) {
		return "unavailable", nil
	}
	if err != nil {
		return "", err
	}
	return string(status), nil
}
