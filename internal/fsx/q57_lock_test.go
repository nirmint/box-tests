package fsx

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestTryLockReleasedOnProcessExit(t *testing.T) {
	const pathVar = "HC_Q57_TEST_LOCK_PATH"
	if path := os.Getenv(pathVar); path != "" {
		release, err := TryLock(path)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		fmt.Println("locked")
		var b [1]byte
		os.Stdin.Read(b[:]) // the parent kills this process while it holds the lock
		return
	}
	path := filepath.Join(t.TempDir(), "serve.lock")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, exe, "-test.run=^TestTryLockReleasedOnProcessExit$")
	child.Env = append(os.Environ(), pathVar+"="+path)
	stdin, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if child.ProcessState == nil {
			child.Process.Kill()
			child.Wait()
		}
	}()
	if ready, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || ready != "locked\n" {
		t.Fatalf("lock holder did not start: %q, %v", ready, err)
	}
	if release, err := TryLock(path); !errors.Is(err, ErrLocked) {
		if release != nil {
			release()
		}
		t.Fatalf("TryLock during another process's hold: %v, want ErrLocked", err)
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := child.Wait(); err == nil {
		t.Fatal("lock holder exited normally")
	}
	release, err := TryLock(path)
	if err != nil {
		t.Fatalf("TryLock after killing the holder: %v", err)
	}
	release()
}
