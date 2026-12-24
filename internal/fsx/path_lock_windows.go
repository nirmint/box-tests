package fsx

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
)

// userPathLockDir on Windows (compile only, HD-065): one folder in the account's own profile, whose access the
// profile's ACLs set (Windows has no 0700 mode bits).
func userPathLockDir() (string, error) {
	account, err := user.Current()
	if err != nil {
		return "", fmt.Errorf("write locks need this account's home folder (%v). The file was not written", err)
	}
	return privateLockDir(filepath.Join(account.HomeDir, ".harness-core-path-locks"))
}

// privateLockDir on Windows makes dir when it is missing and refuses a link or a file in its place (Q70).
func privateLockDir(dir string) (string, error) {
	if err := os.MkdirAll(dir, DirPerm); err != nil {
		return "", fmt.Errorf("could not make the write-lock folder %s (%v). The file was not written", dir, err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return "", fmt.Errorf("could not read the write-lock folder %s (%v). The file was not written", dir, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("the write-lock folder %s is not a plain folder (a link or a file is in its place): move it away and try again. The file was not written", dir)
	}
	return dir, nil
}
