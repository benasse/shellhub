package sysinfo

import (
	"fmt"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// WindowsRelease uses Windows APIs rather than Unix os-release files.
func WindowsRelease() (*OSRelease, error) {
	version := windows.RtlGetVersion()
	name := "Windows"
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer key.Close()
	if product, _, err := key.GetStringValue("ProductName"); err == nil {
		name = product
	}
	// Some Windows 11 installations retain a Windows 10 ProductName.
	if version.ProductType == 1 /* VER_NT_WORKSTATION */ && version.BuildNumber >= 22000 {
		name = "Windows 11"
	}
	return &OSRelease{ID: "windows", Name: fmt.Sprintf("%s (build %d)", name, version.BuildNumber)}, nil
}
