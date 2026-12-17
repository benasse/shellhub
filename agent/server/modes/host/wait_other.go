//go:build (!linux) && !windows

package host

import "os/exec"

func waitThenStopReap(cmd *exec.Cmd, stopReap func()) error {
	err := cmd.Wait()
	stopReap()

	return err
}
