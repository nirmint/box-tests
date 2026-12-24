package fsx

import (
	"fmt"
	"testing"
)

func TestPathLockNamesUseABoundedSet(t *testing.T) {
	names := map[string]bool{}
	for i := 0; i < 1000; i++ {
		names[pathLockName(fmt.Sprintf("/workspace/file-%d", i))] = true
	}
	if len(names) < 2 || len(names) > 256 {
		t.Fatalf("1000 paths locked through %d names", len(names))
	}
	if pathLockName("/Project/Notes.txt") != pathLockName("/project/notes.TXT") {
		t.Fatal("case variants can take different locks")
	}
}
