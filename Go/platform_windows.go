//go:build windows

package main

import (
	"io/fs"
	"os"
	"syscall"
	"unsafe"
)

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")

	procGetConsoleMode = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode = kernel32.NewProc("SetConsoleMode")
	procConvertSDDL    = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetSDDacl      = advapi32.NewProc("GetSecurityDescriptorDacl")
	procSetNamedSecInf = advapi32.NewProc("SetNamedSecurityInfoW")
)

func defaultSearchPath() string { return `C:\` }

func defaultPrunes() []string { return nil }

func caseInsensitiveFS() bool { return true }

// On Windows, junctions and links are not followed, so the traversal never leaves the volume.
func deviceID(fi fs.FileInfo) (uint64, bool) { return 0, false }

func keyFilePermsWarning(fi fs.FileInfo) bool { return false }

// enableVT enables ANSI sequences (colors) in the Windows 10+ console.
func enableVT() bool {
	ok := false
	for _, f := range []*os.File{os.Stdout, os.Stderr} {
		var mode uint32
		h := f.Fd()
		if r, _, _ := procGetConsoleMode.Call(h, uintptr(unsafe.Pointer(&mode))); r == 0 {
			continue
		}
		const enableVirtualTerminalProcessing = 0x0004
		if r, _, _ := procSetConsoleMode.Call(h, uintptr(mode|enableVirtualTerminalProcessing)); r != 0 && f == os.Stdout {
			ok = true
		}
	}
	return ok
}

// secureDir applies a protected DACL (no inheritance) to the reports folder, granting
// full control only to SYSTEM, Administrators and the current user. Files created
// inside it inherit that DACL.
func secureDir(path string) error {
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return err
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return err
	}
	sid, err := tu.User.Sid.String()
	if err != nil {
		return err
	}
	sddl, err := syscall.UTF16PtrFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + sid + ")")
	if err != nil {
		return err
	}
	var sd uintptr
	const sddlRevision1 = 1
	if r, _, e := procConvertSDDL.Call(uintptr(unsafe.Pointer(sddl)), sddlRevision1, uintptr(unsafe.Pointer(&sd)), 0); r == 0 {
		return e
	}
	defer syscall.LocalFree(syscall.Handle(sd))

	var present, defaulted int32
	var dacl uintptr
	if r, _, e := procGetSDDacl.Call(sd, uintptr(unsafe.Pointer(&present)), uintptr(unsafe.Pointer(&dacl)), uintptr(unsafe.Pointer(&defaulted))); r == 0 {
		return e
	}
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	const (
		seFileObject                     = 1
		daclSecurityInformation          = 0x00000004
		protectedDaclSecurityInformation = 0x80000000
	)
	if r, _, _ := procSetNamedSecInf.Call(uintptr(unsafe.Pointer(p)), seFileObject,
		daclSecurityInformation|protectedDaclSecurityInformation, 0, 0, dacl, 0); r != 0 {
		return syscall.Errno(r)
	}
	return nil
}
