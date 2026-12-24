package fsx

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestFailedAppendRestoresOriginalLength(t *testing.T) {
	for _, failSync := range []bool{false, true} {
		name := "short write"
		if failSync {
			name = "sync"
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "history.jsonl")
			f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, FilePerm)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			before := "first line\n"
			if _, err := f.WriteString(before); err != nil {
				t.Fatal(err)
			}
			inject := &q67BrokenAppend{File: f, failSync: failSync}
			if err := appendDurableLine(inject, int64(len(before)), []byte("second line\n")); err == nil {
				t.Fatal("an incomplete append reported success")
			}
			got, err := os.ReadFile(path)
			if err != nil || string(got) != before {
				t.Fatalf("failed append left bytes behind: %q, %v", got, err)
			}
		})
	}
}

type q67BrokenAppend struct {
	*os.File
	failSync bool
}

func (f *q67BrokenAppend) Write(b []byte) (int, error) {
	if f.failSync {
		return f.File.Write(b)
	}
	return f.File.Write(b[:len(b)/2])
}

func (f *q67BrokenAppend) Sync() error {
	if f.failSync {
		f.failSync = false
		return errors.New("fixture sync error")
	}
	return f.File.Sync()
}
