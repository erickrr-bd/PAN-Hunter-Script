//go:build !windows

package main

import (
	"io/fs"
	"os"
	"runtime"
	"syscall"
)

func defaultSearchPath() string { return "/" }

// Virtual file systems that are never traversed.
func defaultPrunes() []string {
	if runtime.GOOS == "darwin" {
		// /System/Volumes holds "firmlinks" that duplicate /Users, /Applications, etc.
		return []string{"/dev", "/System/Volumes"}
	}
	return []string{"/proc", "/sys", "/dev", "/run"}
}

func caseInsensitiveFS() bool { return runtime.GOOS == "darwin" }

func deviceID(fi fs.FileInfo) (uint64, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Dev), true
}

// MkdirTemp already creates the folder with 0700 permissions; it is enforced again in case of an unusual umask.
func secureDir(path string) error { return os.Chmod(path, 0o700) }

func enableVT() bool { return true }

func keyFilePermsWarning(fi fs.FileInfo) bool { return fi.Mode().Perm()&0o077 != 0 }
