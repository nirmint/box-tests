//go:build !windows

package fsx

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

// lockDirOwner reads the account that owns a folder. Tests replace it to fake another owner (they run without root).
var lockDirOwner = func(info os.FileInfo) (int, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}

// accountHome reads this account's home folder from the user database, for a process started without HOME.
// Tests replace it.
var accountHome = func() (string, error) {
	u, err := user.LookupId(strconv.Itoa(os.Geteuid()))
	if err != nil {
		return "", err
	}
	return u.HomeDir, nil
}

// userPathLockDir is this user's one private folder for path locks (F94, F143; Q70). It is outside /tmp: another
// account cannot make it first, a PrivateTmp service sees the same folder as a shell, and no tmp cleaner empties it.
// The fallback order: $XDG_CACHE_HOME, then $HOME/.cache, then the account's home folder from the user database (a
// service started without HOME); relative values are skipped (the XDG rule). With none of them the error says so.
// Never /tmp: two processes of one user that saw different temp folders would not exclude each other.
func userPathLockDir() (string, error) {
	base, err := lockCacheBase()
	if err != nil {
		return "", err
	}
	return privateLockDir(filepath.Join(base, "harness-core", "locks"))
}

func lockCacheBase() (string, error) {
	if dir := os.Getenv("XDG_CACHE_HOME"); filepath.IsAbs(dir) {
		return dir, nil
	}
	if home := os.Getenv("HOME"); filepath.IsAbs(home) {
		return filepath.Join(home, ".cache"), nil
	}
	if home, err := accountHome(); err == nil && filepath.IsAbs(home) {
		return filepath.Join(home, ".cache"), nil
	}
	return "", errors.New("write locks need a private folder, but HOME and XDG_CACHE_HOME are not set and this account has no home folder: set HOME or XDG_CACHE_HOME to a folder you own. The file was not written")
}

// privateLockDir makes dir with mode 0700 when it is missing, and refuses it in plain words unless it is a real
// folder of this account with mode 0700. A folder that already exists is never changed: a wrong one is the owner's
// to look at, not ours to open up or take over.
func privateLockDir(dir string) (string, error) {
	if err := os.MkdirAll(filepath.Dir(dir), DirPerm); err != nil {
		return "", lockDirError(dir, err)
	}
	if err := os.Mkdir(dir, DirPerm); err == nil {
		// Made just now: the exact mode, whatever the umask.
		if err := os.Chmod(dir, DirPerm); err != nil {
			return "", lockDirError(dir, err)
		}
	} else if !errors.Is(err, fs.ErrExist) {
		return "", lockDirError(dir, err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return "", lockDirError(dir, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("the write-lock folder %s is not a plain folder (a link or a file is in its place): move it away and try again. The file was not written", dir)
	}
	owner, ok := lockDirOwner(info)
	if !ok {
		return "", fmt.Errorf("the owner of the write-lock folder %s cannot be read; it must belong to this account with mode 0700. The file was not written", dir)
	}
	if owner != os.Geteuid() {
		return "", fmt.Errorf("the write-lock folder %s belongs to another account; it must be yours with mode 0700. The file was not written", dir)
	}
	if perm := info.Mode().Perm(); perm != DirPerm {
		return "", fmt.Errorf("the write-lock folder %s has mode %04o; it must be 0700 (fix: chmod 700 %s). The file was not written", dir, perm, dir)
	}
	return dir, nil
}

func lockDirError(dir string, err error) error {
	return fmt.Errorf("could not make the write-lock folder %s (%v): it needs a folder this account can write; set HOME or XDG_CACHE_HOME to one. The file was not written", dir, err)
}
