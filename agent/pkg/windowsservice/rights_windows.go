package windowsservice

import (
	"golang.org/x/sys/windows"
	"unsafe"
)

type unicodeString struct {
	Length, MaximumLength uint16
	Buffer                *uint16
}
type objectAttributes struct {
	Length                   uint32
	RootDirectory            uintptr
	ObjectName               uintptr
	Attributes               uint32
	SecurityDescriptor       uintptr
	SecurityQualityOfService uintptr
}

func SetServiceLogonRight(account string, remove bool) error {
	sid, _, _, err := windows.LookupSID(".", account)
	if err != nil {
		return err
	}
	dll := windows.NewLazySystemDLL("advapi32.dll")
	open := dll.NewProc("LsaOpenPolicy")
	closePolicy := dll.NewProc("LsaClose")
	toError := dll.NewProc("LsaNtStatusToWinError")
	attrs := objectAttributes{Length: uint32(unsafe.Sizeof(objectAttributes{}))}
	var handle uintptr
	status, _, _ := open.Call(0, uintptr(unsafe.Pointer(&attrs)), 0x810, uintptr(unsafe.Pointer(&handle)))
	check := func(status uintptr) error {
		if status == 0 {
			return nil
		}
		code, _, _ := toError.Call(status)
		return windows.Errno(code)
	}
	if err := check(status); err != nil {
		return err
	}
	defer closePolicy.Call(handle)
	chars, err := windows.UTF16FromString("SeServiceLogonRight")
	if err != nil {
		return err
	}
	right := unicodeString{Length: uint16((len(chars) - 1) * 2), MaximumLength: uint16(len(chars) * 2), Buffer: &chars[0]}
	if remove {
		status, _, _ = dll.NewProc("LsaRemoveAccountRights").Call(handle, uintptr(unsafe.Pointer(sid)), 0, uintptr(unsafe.Pointer(&right)), 1)
	} else {
		status, _, _ = dll.NewProc("LsaAddAccountRights").Call(handle, uintptr(unsafe.Pointer(sid)), uintptr(unsafe.Pointer(&right)), 1)
	}
	err = check(status)
	// LSA drops its account entry when the last assigned right is removed.
	// Repeating an uninstall must also succeed when that entry is already gone.
	if remove && err == windows.ERROR_FILE_NOT_FOUND {
		return nil
	}
	return err
}
