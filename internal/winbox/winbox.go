// Package winbox runs a bot's command on Windows in a closed box, without administrator rights.
//
// Windows has no single switch for that. The box is made of six things, and each was tried on a real machine before it was put
// together here:
//
//   - The command's token. For every change Windows checks twice: once for the person, and once only for a few numbers in the
//     token. Each work folder has a number of its own, and only the commands of its bot carry it. So a command changes its work
//     folders and nothing else.
//   - Levels. The command runs a step below the person's programs. Hidden folders are marked "not to be read from below", and
//     work folders lie on the command's own level. The marks count however a file is reached: by its short name, by a link, by
//     its number, by \\localhost.
//   - A logon session of its own. The person's password store and what Windows sealed for the person stay shut.
//   - A screen of its own, so the command sees neither the person's windows nor the clipboard.
//   - A job. It holds everything that the command starts, has one memory limit for all of it, and ends it when the command ends,
//     when it is stopped and when this agent ends. What a service of Windows started for the command ends by its logon.
//   - A shield around this agent itself: a command can neither end it nor look into it.
//
// What Windows cannot do without administrator rights is said by Protects.
package winbox

import (
	"errors"
	"fmt"

	"nirmint/internal/phonetext"
)

// Rules say what a command may do. Every path is a full one.
type Rules struct {
	// Dir is where the command starts. Being there gives no right to change anything: that is what Write is for.
	Dir string
	// Write are the only folders that the command may change, each with everything in it.
	Write []string
	// Hide are the folders and files that the command cannot see. The rule for the closer folder counts, and for the same
	// folder Write does. One that is not there is skipped.
	Hide []string
	// Network and Loopback allow the internet and the network inside this computer. Windows cannot close either of them for a
	// single program, so a command without Network runs only when the person accepted exactly that: AcceptOpenNetwork.
	Network, Loopback bool
	AcceptOpenNetwork bool
	// MemoryMax is how many bytes the command and everything it starts may have together, 0 for no limit.
	MemoryMax int64
}

// ErrKilled is what Wait says about a command that Kill ended.
var ErrKilled = errors.New("the command was stopped")

// MemoryError is what Wait says about a command that wanted more memory than it may have. The whole family was ended. Windows
// refuses memory before it is used and does not say how much was asked for, so Used is the limit itself or a little more.
type MemoryError struct{ Used, Limit int64 }

func (e *MemoryError) Error() string {
	return fmt.Sprintf("the command was stopped: it used %d MB of memory, and %d MB is the limit", e.Used>>20, e.Limit>>20)
}

// Protects says in plain words what the box cannot do on Windows. The keys are the codes of the text catalog.
func Protects() map[string]string {
	gaps := map[string]string{}
	for _, e := range []phonetext.Entry{phonetext.WindowsBoxNetwork, phonetext.WindowsBoxLocal, phonetext.WindowsBoxPrograms,
		phonetext.WindowsBoxCopies, phonetext.WindowsBoxAll, phonetext.WindowsBoxLower, phonetext.WindowsBoxMoved,
		phonetext.WindowsBoxLate, phonetext.WindowsBoxDrives, phonetext.WindowsBoxShell} {
		gaps[e.Code] = e.Template
	}
	return gaps
}
