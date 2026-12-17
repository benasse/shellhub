package keygen

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// chmod does not set Windows DACLs. Create protected objects, never tighten an
// attacker-owned object in place: an old WRITE_DAC handle would remain usable.
type keySecurity struct {
	user         string
	trusted      map[string]bool
	adminsLoaded bool
}

func newKeySecurity() (*keySecurity, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	user := u.User.Sid.String()
	return &keySecurity{user: user, trusted: map[string]bool{user: true, "S-1-5-18": true, "S-1-5-32-544": true,
		"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": true}}, nil
}

func (s *keySecurity) trustedSID(sid *windows.SID) (bool, error) {
	if sid == nil {
		return false, errors.New("missing filesystem SID")
	}
	if s.trusted[sid.String()] {
		return true, nil
	}
	if s.adminsLoaded {
		return false, nil
	}
	// An existing installed key may be owned by the installing administrator,
	// rather than by the service account. Enumerate SIDs without resolving names
	// of individual members (including disconnected domain accounts).
	admins, err := windows.StringToSid("S-1-5-32-544")
	if err != nil {
		return false, err
	}
	name, _, _, err := admins.LookupAccount("")
	if err != nil {
		return false, err
	}
	group, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false, err
	}
	proc := windows.NewLazySystemDLL("netapi32.dll").NewProc("NetLocalGroupGetMembers")
	var resume uintptr
	for {
		var buf *byte
		var count, total uint32
		status, _, _ := proc.Call(0, uintptr(unsafe.Pointer(group)), 0, uintptr(unsafe.Pointer(&buf)), 0xffffffff,
			uintptr(unsafe.Pointer(&count)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
		if status != 0 && status != 234 {
			return false, windows.Errno(status)
		}
		if buf != nil {
			for _, member := range unsafe.Slice((**windows.SID)(unsafe.Pointer(buf)), int(count)) {
				s.trusted[member.String()] = true
			}
			_ = windows.NetApiBufferFree(buf)
		}
		if status == 0 {
			break
		}
	}
	s.adminsLoaded = true
	return s.trusted[sid.String()], nil
}

func (s *keySecurity) attributes(directory bool) (*windows.SecurityAttributes, error) {
	inherit := ""
	if directory {
		inherit = "OICI"
	}
	sd, err := windows.SecurityDescriptorFromString("O:" + s.user + "D:P(A;" + inherit + ";FA;;;SY)(A;" + inherit + ";FA;;;BA)(A;" + inherit + ";FA;;;" + s.user + ")")
	if err != nil {
		return nil, err
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}, nil
}

func (s *keySecurity) validate(handle windows.Handle, directory, ancestor bool) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("reparse points are not allowed")
	}
	if (info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory {
		return errors.New("unexpected filesystem object type")
	}
	if !directory && info.NumberOfLinks != 1 {
		return errors.New("hard-linked private files are not allowed")
	}
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	trusted, err := s.trustedSID(owner)
	if err != nil {
		return err
	}
	if !trusted {
		return errors.New("untrusted filesystem owner")
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if acl == nil {
		return errors.New("null DACL is not allowed")
	}
	mask := windows.ACCESS_MASK(windows.WRITE_DAC | windows.WRITE_OWNER | windows.DELETE | 0x40 /* FILE_DELETE_CHILD */ | windows.GENERIC_WRITE | windows.GENERIC_ALL)
	if !ancestor {
		mask |= windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES
	}
	if !directory {
		mask |= windows.FILE_READ_DATA | windows.GENERIC_READ
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return errors.New("unsupported private-file ACL entry")
		}
		if ace.Mask&mask == 0 {
			continue
		}
		trusted, err := s.trustedSID((*windows.SID)(unsafe.Pointer(&ace.SidStart)))
		if err != nil {
			return err
		}
		if !trusted {
			return errors.New("unsafe filesystem permissions")
		}
	}
	return nil
}

// Pin each ancestor without write/delete sharing until the leaf is opened. The
// ACL checks exclude untrusted deletion, ownership and DACL modification.
func (s *keySecurity) parents(filename string, create, parentIsAncestor bool) (func(), error) {
	var handles []windows.Handle
	closeAll := func() {
		for i := len(handles) - 1; i >= 0; i-- {
			_ = windows.CloseHandle(handles[i])
		}
	}
	var paths []string
	for dir := filepath.Dir(filename); ; dir = filepath.Dir(dir) {
		paths = append(paths, dir)
		if filepath.Dir(dir) == dir {
			break
		}
	}
	for i := len(paths) - 1; i >= 0; i-- {
		path, err := windows.UTF16PtrFromString(paths[i])
		if err != nil {
			closeAll()
			return nil, err
		}
		h, err := windows.CreateFile(path, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			if !create {
				closeAll()
				return nil, err
			}
			attr, e := s.attributes(true)
			if e != nil {
				closeAll()
				return nil, e
			}
			err = windows.CreateDirectory(path, attr)
			runtime.KeepAlive(attr)
			if err != nil {
				closeAll()
				return nil, err
			} // a competing creator must not be adopted
			h, err = windows.CreateFile(path, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		}
		if err != nil {
			closeAll()
			return nil, err
		}
		handles = append(handles, h)
		if err = s.validate(h, true, i != 0 || parentIsAncestor); err != nil {
			closeAll()
			return nil, fmt.Errorf("directory %s: %w", paths[i], err)
		}
	}
	return closeAll, nil
}

func privateFilePath(filename string) (string, error) {
	path, err := filepath.Abs(filename)
	if err != nil {
		return "", err
	}
	if len(filepath.VolumeName(path)) != 2 {
		return "", errors.New("private files require a local drive path")
	}
	if strings.Contains(path[2:], ":") {
		return "", errors.New("alternate data streams are not allowed for private files")
	}
	volume, err := windows.UTF16PtrFromString(filepath.VolumeName(path) + `\`)
	if err != nil {
		return "", err
	}
	if windows.GetDriveType(volume) != windows.DRIVE_FIXED {
		return "", errors.New("private files require a fixed local drive")
	}
	return path, nil
}

func openPrivateKeyForWrite(filename string) (*os.File, error) {
	path, err := privateFilePath(filename)
	if err != nil {
		return nil, err
	}
	security, err := newKeySecurity()
	if err != nil {
		return nil, err
	}
	closeParents, err := security.parents(path, true, false)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyPermissions, err)
	}
	defer closeParents()
	attr, err := security.attributes(false)
	if err != nil {
		return nil, err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ, attr, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	runtime.KeepAlive(attr)
	if err != nil {
		return nil, err
	}
	// Verify the filesystem actually applied the DACL before any key bytes are
	// written (a filesystem without persistent ACLs must not receive a secret).
	if err = security.validate(h, false, false); err != nil {
		_ = windows.CloseHandle(h)
		_ = windows.DeleteFile(name)
		return nil, fmt.Errorf("%w: %w", ErrKeyPermissions, err)
	}
	return os.NewFile(uintptr(h), path), nil
}

// ValidatePrivateFile checks a Windows key/configuration without changing it.
// An exposed existing object cannot be made trustworthy by changing its ACL:
// previous readers or WRITE_DAC handles may still exist.
func ValidatePrivateFile(filename string) error {
	path, err := privateFilePath(filename)
	if err != nil {
		return err
	}
	security, err := newKeySecurity()
	if err != nil {
		return err
	}
	closeParents, err := security.parents(path, false, false)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrKeyPermissions, err)
	}
	defer closeParents()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(name, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if err = security.validate(h, false, false); err != nil {
		return fmt.Errorf("%w: %w", ErrKeyPermissions, err)
	}
	return nil
}

func ensurePrivateKey(filename string) error {
	if _, err := os.Lstat(filename); errors.Is(err, os.ErrNotExist) {
		return GeneratePrivateKey(filename)
	} else if err != nil {
		return err
	}
	return ValidatePrivateFile(filename)
}

// CreateInstallationDirectory is an elevated installer helper. In particular,
// CREATE_ALREADY_EXISTS must fail: no preexisting directory is adopted, even
// if an unprivileged process creates it after the PowerShell preflight check.
func CreateInstallationDirectory(filename string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("protected installation directories require elevation")
	}
	path, err := privateFilePath(filename)
	if err != nil {
		return err
	}
	if len(path) <= 3 {
		return errors.New("a drive root is not an installation directory")
	}
	security, err := newKeySecurity()
	if err != nil {
		return err
	}
	closeParents, err := security.parents(path, false, true)
	if err != nil {
		return err
	}
	defer closeParents()
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	attr := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	err = windows.CreateDirectory(name, attr)
	runtime.KeepAlive(attr)
	return err
}
