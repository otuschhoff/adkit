//go:build windows

package keytabfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const windowsFileAllAccess = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1ff

func writePrivateAtomic(path string, data []byte) error {
	if err := validateWindowsWritePath(path); err != nil {
		return err
	}
	sa, err := ownerPrivateSecurityAttributes()
	if err != nil {
		return err
	}
	tmpPath, err := randomTempPath(path)
	if err != nil {
		return err
	}
	tmpPtr, err := windows.UTF16PtrFromString(tmpPath)
	if err != nil {
		return fmt.Errorf("encode temporary keytab path: %w", err)
	}
	handle, err := windows.CreateFile(
		tmpPtr,
		windows.GENERIC_WRITE|windows.GENERIC_READ,
		0,
		sa,
		windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return fmt.Errorf("create private temporary keytab file: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	file := os.NewFile(uintptr(handle), tmpPath)
	if err := writeAndSyncWindowsFile(file, data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close temporary keytab file: %w", err)
	}
	dstPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("encode target keytab path: %w", err)
	}
	if err := windows.MoveFileEx(tmpPtr, dstPtr, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return fmt.Errorf("atomically replace keytab file: %w", err)
	}
	cleanup = false
	return nil
}

func writeAndSyncWindowsFile(file *os.File, data []byte) error {
	written := 0
	for written < len(data) {
		n, err := file.Write(data[written:])
		if err != nil {
			return fmt.Errorf("write temporary keytab file: %w", err)
		}
		if n <= 0 {
			return errors.New("short write to temporary keytab file")
		}
		written += n
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync temporary keytab file: %w", err)
	}
	return nil
}

func validateWindowsWritePath(path string) error {
	volume := filepath.VolumeName(path)
	if len(volume) != 2 || volume[1] != ':' || !filepath.IsAbs(path) {
		return errors.New("Windows keytab write path must be an absolute local-drive path")
	}
	if strings.ContainsAny(path[2:], ":\x00\r\n") {
		return errors.New("Windows keytab write path cannot contain alternate streams or control characters")
	}
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("encode Windows keytab path: %w", err)
	}
	attrs, err := windows.GetFileAttributes(ptr)
	if err == nil && attrs&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return errors.New("Windows keytab target must not be a directory or reparse point")
	}
	return nil
}

func ownerPrivateSecurityAttributes() (*windows.SecurityAttributes, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("query current Windows token user: %w", err)
	}
	if user == nil || user.User.Sid == nil {
		return nil, errors.New("current Windows user SID is unavailable")
	}
	systemSID, err := windows.StringToSid("S-1-5-18")
	if err != nil {
		return nil, fmt.Errorf("parse SYSTEM SID: %w", err)
	}
	adminsSID, err := windows.StringToSid("S-1-5-32-544")
	if err != nil {
		return nil, fmt.Errorf("parse Administrators SID: %w", err)
	}
	access := []windows.EXPLICIT_ACCESS{
		explicitFullControl(user.User.Sid),
		explicitFullControl(systemSID),
		explicitFullControl(adminsSID),
	}
	acl, err := windows.ACLFromEntries(access, nil)
	if err != nil {
		return nil, fmt.Errorf("build private keytab DACL: %w", err)
	}
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return nil, fmt.Errorf("create private keytab security descriptor: %w", err)
	}
	if err := sd.SetDACL(acl, true, false); err != nil {
		return nil, fmt.Errorf("assign private keytab DACL: %w", err)
	}
	if err := sd.SetControl(windows.SE_DACL_PROTECTED, windows.SE_DACL_PROTECTED); err != nil {
		return nil, fmt.Errorf("protect private keytab DACL: %w", err)
	}
	return &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}, nil
}

func explicitFullControl(sid *windows.SID) windows.EXPLICIT_ACCESS {
	return windows.EXPLICIT_ACCESS{
		AccessPermissions: windowsFileAllAccess,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}
}
