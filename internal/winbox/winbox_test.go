package winbox

import (
	"strings"
	"testing"

	"nirmint/internal/phonetext"
)

// What the box cannot do is said, all of it: every gap that the catalog knows, in the words that the person reads.
func TestEveryGapIsSaid(t *testing.T) {
	said := Protects()
	if got := said["windows.box.network"]; got != "On Windows a bot's commands can use the internet." {
		t.Errorf("about the internet: %q", got)
	}
	for _, e := range phonetext.Entries() {
		if rest, ours := strings.CutPrefix(e.Code, "windows.box."); !ours || strings.Contains(rest, ".") {
			continue // the others say why a command did not run
		}
		if said[e.Code] != e.Template {
			t.Errorf("%s: %q, not %q", e.Code, said[e.Code], e.Template)
		}
		delete(said, e.Code)
	}
	if len(said) > 0 {
		t.Errorf("not in the catalog: %v", said)
	}
}

func TestMemoryErrorHasBothNumbers(t *testing.T) {
	if got := (&MemoryError{Used: 65 << 20, Limit: 64 << 20}).Error(); got != "the command was stopped: it used 65 MB of memory, and 64 MB is the limit" {
		t.Error(got)
	}
}
