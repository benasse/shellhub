package windowsservice

import (
	"golang.org/x/sys/windows/svc/mgr"
	"time"
)

// ConfigureRecovery never requests a machine reboot or executes an external command.
func ConfigureRecovery(name string, enable bool) error {
	m, e := mgr.Connect()
	if e != nil {
		return e
	}
	defer m.Disconnect()
	s, e := m.OpenService(name)
	if e != nil {
		return e
	}
	defer s.Close()
	actions := []mgr.RecoveryAction{{Type: mgr.NoAction}}
	if enable {
		actions = []mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second}, {Type: mgr.ServiceRestart, Delay: 15 * time.Second}, {Type: mgr.ServiceRestart, Delay: 60 * time.Second}}
	}
	if e = s.SetRecoveryActions(actions, 86400); e != nil {
		return e
	}
	return s.SetRecoveryActionsOnNonCrashFailures(enable)
}
