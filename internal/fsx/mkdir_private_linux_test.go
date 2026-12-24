package fsx

import (
	"os"
	"syscall"
	"testing"
	"time"
)

// Every lock makes sure of its folder. A folder that is right is left alone: setting its mode again would be a write
// to the disk each time.
func TestMkdirPrivateLeavesARightFolderAlone(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, DirPerm); err != nil {
		t.Fatal(err)
	}
	changed := func() syscall.Timespec {
		t.Helper()
		var st syscall.Stat_t
		if err := syscall.Stat(dir, &st); err != nil {
			t.Fatal(err)
		}
		return st.Ctim
	}
	before := changed()
	time.Sleep(20 * time.Millisecond) // longer than a tick of the file system's clock
	if err := MkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
	if after := changed(); after != before {
		t.Errorf("the folder was changed again: %v, before %v", after, before)
	}
}
