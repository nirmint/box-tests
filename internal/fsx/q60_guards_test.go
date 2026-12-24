package fsx

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestWithinRefusesTheParentWithAnySeparator(t *testing.T) {
	root := t.TempDir()
	if !Within(filepath.Join(root, "dir", "file"), root) || Within(root+"-sibling", root) {
		t.Fatal("Within did not distinguish a child from a sibling")
	}
	for _, sep := range []byte{'/', '\\'} {
		s := string(sep)
		if !withinRelative("dir"+s+"file", nil, sep) || !withinRelative("..suffix"+s+"file", nil, sep) {
			t.Errorf("separator %q: a child was refused", sep)
		}
		if withinRelative("..", nil, sep) || withinRelative(".."+s+"sibling", nil, sep) {
			t.Errorf("separator %q: a parent or sibling was accepted", sep)
		}
	}
}

func TestAppendAfterAHalfLineStaysReadable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	half := []byte(`{"name":"cut`)
	if err := os.WriteFile(path, half, FilePerm); err != nil {
		t.Fatal(err)
	}
	want := []byte("{\"name\":\"next\"}\n")
	offset, length, err := AppendJSONL(path, map[string]string{"name": "next"})
	if err != nil {
		t.Fatal(err)
	}
	record, err := ReadAt(path, offset, length)
	if err != nil || !bytes.Equal(record, want) {
		t.Errorf("indexed record = %q, err = %v", record, err)
	}
	if offset != int64(len(half)+1) || length != len(want) {
		t.Errorf("indexed span = (%d, %d), want (%d, %d)", offset, length, len(half)+1, len(want))
	}
	all, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(all, []byte("\n"))
	if len(lines) != 3 || !bytes.Equal(lines[0], half) || json.Valid(lines[0]) || !json.Valid(lines[1]) || len(lines[2]) != 0 {
		t.Fatalf("want the damaged line and a separate valid record, got %q", all)
	}
}
