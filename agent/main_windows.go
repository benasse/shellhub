package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/shellhub-io/shellhub/agent/pkg/windowsservice"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"time"

	"github.com/shellhub-io/shellhub/agent/pkg/agentd"
	"github.com/shellhub-io/shellhub/agent/pkg/keygen"
	"github.com/shellhub-io/shellhub/agent/server/modes/windowshost"
	"github.com/shellhub-io/shellhub/pkg/api/client"
	"github.com/shellhub-io/shellhub/pkg/models"
	log "github.com/sirupsen/logrus"
)

func main() {
	// Keep local Windows builds consistent with the version sent to the API.
	if AgentVersion == "" {
		AgentVersion = "0.33.0"
	}

	consolePID := flag.Uint(windowshost.ConsoleInterruptFlag, 0, "internal helper: signal the specified session console")
	check := flag.Bool("registration-check", false, "authorize, report enrollment and exit without serving SSH")
	timeout := flag.Duration("timeout", 45*time.Second, "authorization deadline for registration-check")
	version := flag.Bool("version", false, "print build version")
	asService := flag.Bool("service", false, "run under the Windows Service Control Manager")
	serviceName := flag.String("service-name", "ShellHubAgent", "managed Windows service and event source name")
	configFile := flag.String("config-file", "", "absolute protected Windows service configuration")
	right := flag.String("service-right", "", "installer helper: grant or revoke service logon")
	account := flag.String("service-account", "", "installer helper: local account")
	protectedDirectory := flag.String("create-protected-directory", "", "installer helper: exclusively create a protected local directory")
	recovery := flag.String("service-recovery", "", "installer helper: enable or disable restart recovery")
	eventAction := flag.String("event-source", "", "installer helper: install or remove event source")
	flag.Parse()
	if *protectedDirectory != "" {
		if err := keygen.CreateInstallationDirectory(*protectedDirectory); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if !regexp.MustCompile("^[A-Za-z][A-Za-z0-9-]{0,63}$").MatchString(*serviceName) {
		fmt.Fprintln(os.Stderr, "invalid service name")
		os.Exit(1)
	}
	if *right != "" || *eventAction != "" || *recovery != "" {
		var err error
		switch {
		case *recovery == "enable":
			err = windowsservice.ConfigureRecovery(*serviceName, true)
		case *recovery == "disable":
			err = windowsservice.ConfigureRecovery(*serviceName, false)
		case *right == "grant":
			err = windowsservice.SetServiceLogonRight(*account, false)
		case *right == "revoke":
			err = windowsservice.SetServiceLogonRight(*account, true)
		case *eventAction == "install":
			err = eventlog.InstallAsEventCreate(*serviceName, eventlog.Error|eventlog.Warning|eventlog.Info)
		case *eventAction == "remove":
			err = eventlog.Remove(*serviceName)
		default:
			err = errors.New("invalid installer helper operation")
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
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
	if *asService {
		if *configFile == "" {
			*configFile = filepath.Join(agentd.WindowsDataDirectory, "config.env")
		}
		err := svc.Run(*serviceName, &windowsservice.Handler{Run: func(ctx context.Context, ready func()) error {
			if err := keygen.ValidatePrivateFile(*configFile); err != nil {
				return fmt.Errorf("unsafe service configuration: %w", err)
			}
			closeLog, err := windowsservice.ConfigureLogging(*serviceName, filepath.Join(filepath.Dir(*configFile), "agent.log"))
			if err != nil {
				return err
			}
			defer closeLog()
			log.Info("Windows service starting")
			err = runWindowsContext(ctx, false, *timeout, *configFile, ready)
			if ctx.Err() != nil {
				err = ctx.Err()
			}
			if err != nil && !errors.Is(err, context.Canceled) {
				log.WithError(err).Error("Windows service failed")
			} else {
				log.Info("Windows service stopped")
			}
			return err
		}})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if err := runWindowsFile(*check, *timeout, *configFile); err != nil {
		log.WithError(err).Error("Windows agent stopped")
		os.Exit(1)
	}
}

func runWindows(check bool, timeout time.Duration) error { return runWindowsFile(check, timeout, "") }
func runWindowsFile(check bool, timeout time.Duration, configFile string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return runWindowsContext(ctx, check, timeout, configFile, nil)
}
func runWindowsContext(ctx context.Context, check bool, timeout time.Duration, configFile string, ready func()) error {
	var cfg *agentd.Config
	var err error
	if configFile != "" {
		cfg, err = agentd.LoadWindowsServiceConfig(configFile)
	} else {
		cfg, err = agentd.LoadWindowsConfig()
	}
	if err != nil {
		return err
	}
	cfg.Version = AgentVersion
	cfg.Platform = "native"
	if !cfg.HasNamespaceCredential() {
		return errors.New("SHELLHUB_TENANT_ID or provisioning key is required")
	}
	if cfg.SingleUserPassword != "" || cfg.SimpleUserPassword != "" {
		return errors.New("SHELLHUB_SINGLE_USER_PASSWORD and SHELLHUB_SIMPLE_USER_PASSWORD are unsupported on Windows; use the configured local Windows account password")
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
	if check {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	if ready != nil {
		ready()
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
	log.Info("Starting outbound transport with dedicated Windows PowerShell and SFTP sessions")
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
