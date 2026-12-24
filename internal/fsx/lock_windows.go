//go:build windows

package fsx

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// lockFile on Windows (compile only, HD-065): an exclusive companion file made with O_EXCL, retried for up to 30 s;
// a holder that died leaves it behind, so after 30 s the lock is refused (fail closed), never taken by force.
func lockFile(_ *os.File, path string) (func(), error) {
	held := path + ".held"
	deadline := time.Now().Add(30 * time.Second)
	for {
		f, err := os.OpenFile(held, os.O_CREATE|os.O_EXCL|os.O_WRONLY, FilePerm)
		if err == nil {
			f.Close()
			return func() { os.Remove(held) }, nil
		}
		if time.Now().After(deadline) {
			return nil, errors.New("could not take the lock " + held + " (remove it if no nirmint agent is running)")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func tryLockFile(path string, create bool) (func(), error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	// Like os.OpenFile, support long paths, including UNC shares.
	if len(absolute) >= 248 && !strings.HasPrefix(absolute, `\\?\`) && !strings.HasPrefix(absolute, `\\.\`) {
		if strings.HasPrefix(absolute, `\\`) {
			absolute = `\\?\UNC\` + absolute[2:]
		} else {
			absolute = `\\?\` + absolute
		}
	}
	name, err := syscall.UTF16PtrFromString(absolute)
	if err != nil {
		return nil, err
	}
	// No sharing, including for deletion. The kernel closes this handle on process exit.
	disposition := uint32(syscall.OPEN_EXISTING)
	if create {
		disposition = syscall.OPEN_ALWAYS
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_WRITE, 0, nil, disposition, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	const sharingViolation syscall.Errno = 32
	if err == sharingViolation {
		return nil, ErrLocked
	}
	if err != nil {
		return nil, &os.PathError{Op: "lock", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(h), path)
	return func() { f.Close() }, nil
}
