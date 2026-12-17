package sysinfo

import "net"

// PrimaryInterface chooses an active hardware interface deterministically. Its
// address is persisted by the Windows agent, so later adapter changes do not
// change the device identity.
func PrimaryInterface() (*net.Interface, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var selected *net.Interface
	for i := range interfaces {
		iface := &interfaces[i]
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 || len(iface.HardwareAddr) != 6 {
			continue
		}
		if selected == nil || iface.Index < selected.Index {
			selected = iface
		}
	}
	if selected == nil {
		return nil, ErrNoInterfaceFound
	}
	return selected, nil
}
