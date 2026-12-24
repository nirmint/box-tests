package winbox

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"runtime"
	"slices"
	"syscall"
	"time"
	"unsafe"

	"nirmint/internal/agentname"
)

// The helper is this same program, started a second time under another name in a logon session of its own. It stands between the
// agent and the command:
//
//	agent  -> helper (as free as the agent, but in a logon session of its own) -> command (in the box)
//
// The logon session is what keeps the person's password store and everything that Windows sealed for the person shut, because
// Windows gives those out per logon. Only a program that is already in the new logon session can start another one in it, and
// that is all the helper is for. It waits for its order, starts the command, says its number and how it ended.

const helperName = agentname.Command + "-closed-box"

func init() {
	if len(os.Args) == 1 && os.Args[0] == helperName {
		os.Exit(help(os.Stdin, os.Stdout))
	}
}

// order is what the agent tells the helper. Paths go over as bytes, because a name on a Windows drive need not be a valid text.
type order struct {
	Program, Line, Dir []byte
	Env                []uint16
	Numbers            []string          // what the command may change
	Persons            []string          // the logon of the person
	Std                [3]syscall.Handle // the command's input, output and error output, already in the helper
	Job                syscall.Handle
}

// report is what the helper says: one when the command runs or could not be started, and one when it ended.
type report struct {
	PID    uint32 `json:",omitempty"`
	Logon  string `json:",omitempty"` // the number of its logon session
	Ended  bool   `json:",omitempty"`
	Exit   uint32 `json:",omitempty"`
	Failed string `json:",omitempty"` // which step
	Number uint32 `json:",omitempty"` // Windows' number for the reason
	Reason string `json:",omitempty"`
}

const startStep = "start"

func help(in io.Reader, out io.Writer) int {
	say := json.NewEncoder(out)
	fail := func(step string, err error) int {
		var n syscall.Errno
		errors.As(err, &n)
		say.Encode(report{Failed: step, Number: uint32(n), Reason: err.Error()})
		return 1
	}
	own := person()
	if err := shield(own.level); err != nil {
		return fail("shield", err)
	}
	var o order
	if err := json.NewDecoder(in).Decode(&o); err != nil {
		return 1 // the agent is gone
	}
	// A program that crashes ends. Without this it would wait for somebody to press a button on a screen that nobody sees.
	call(setErrorMode, 0x1|0x2|0x8000)
	mine := slices.DeleteFunc(slices.Clone(own.logons), func(l string) bool { return slices.Contains(o.Persons, l) })
	if len(mine) != 1 && !rehearsal {
		return fail("logon", errors.New("there is no logon session of its own"))
	} else if len(mine) == 0 {
		mine = own.logons
	}
	runtime.LockOSThread()
	screen, err := closedScreen(mine[0], o.Persons)
	if err != nil {
		return fail("screen", err)
	}
	token, err := boxToken(o.Numbers, mine[0], o.Persons)
	if err != nil {
		return fail("token", err)
	}
	h, pid, err := launchPatiently(room{token, screen, o.Job}, o)
	if err != nil {
		return fail(startStep, err)
	}
	theirs := append(o.Std[:], o.Job)
	slices.Sort(theirs)
	for _, h := range slices.Compact(theirs) { // the other end must see it when the command closes them
		syscall.CloseHandle(h)
	}
	say.Encode(report{PID: pid, Logon: mine[0]})
	syscall.WaitForSingleObject(h, syscall.INFINITE)
	var exit uint32
	if err := syscall.GetExitCodeProcess(h, &exit); err != nil {
		return fail("end", err)
	}
	say.Encode(report{Ended: true, Exit: exit})
	return 0
}

// rehearsal is true only in tests on Wine, which has no second logon.
var rehearsal = false

// launchPatiently tries again while an antivirus program holds a new file.
func launchPatiently(where room, o order) (h syscall.Handle, pid uint32, err error) {
	program := string(o.Program)
	err = patiently(func() error {
		h, pid, err = launch(where, program, string(o.Line), string(o.Dir), o.Env, o.Std)
		return err
	}, func(err error) bool { return held(err) || errors.Is(err, fs.ErrPermission) && justMade(program) })
	return h, pid, err
}

// held says that another program has the file open only for now.
func held(err error) bool { return errors.Is(err, errShared) || errors.Is(err, errLocked) }

func justMade(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	made := info.ModTime()
	if d, ok := info.Sys().(*syscall.Win32FileAttributeData); ok {
		if c := time.Unix(0, d.CreationTime.Nanoseconds()); c.After(made) { // a copy keeps the older time of the file
			made = c
		}
	}
	return time.Since(made) < 10*time.Second
}

// Jobs.

// A job holds programs together: what a program in it starts is in it too, and nothing gets out.
const (
	limitTogether    = 0x200  // memory of all of them
	limitDieQuietly  = 0x400  // a crash ends the program at once, no window asks what to do
	limitEndWithLast = 0x2000 // they all end when the last handle of the job is closed, also when the agent itself ends

	jobAccounts, jobMessages, jobLimits = 1, 7, 9

	messageMemory = 10 // a program wanted more than the job may have
	messageEnd    = 0xFFFFFFFF
)

type limits struct {
	userTime, jobTime       int64
	flags                   uint32
	minimum, maximum        uintptr
	programs                uint32
	affinity                uintptr
	priority, scheduling    uint32
	io                      [6]uint64
	programMemory, memory   uintptr
	peakProgram, peakMemory uintptr
}

func newJob(memory int64) (syscall.Handle, error) {
	r, err := call(createJobObject, 0, 0)
	if r == 0 {
		return 0, err
	}
	l := limits{flags: limitDieQuietly | limitEndWithLast}
	if memory > 0 {
		l.flags |= limitTogether
		l.memory = uintptr(memory)
	}
	if err := yes(setJobObject, r, jobLimits, uintptr(unsafe.Pointer(&l)), unsafe.Sizeof(l)); err != nil {
		syscall.CloseHandle(syscall.Handle(r))
		return 0, err
	}
	return syscall.Handle(r), nil
}

// most is how much memory the programs of a job had together when it was the most.
func most(job syscall.Handle) int64 {
	var l limits
	if yes(queryJobObject, uintptr(job), jobLimits, uintptr(unsafe.Pointer(&l)), unsafe.Sizeof(l), 0) != nil {
		return 0
	}
	return int64(l.peakMemory)
}

// running is how many programs of a job still run.
func running(job syscall.Handle) int {
	var a struct {
		times                         [4]int64
		faults, all, active, finished uint32
	}
	if yes(queryJobObject, uintptr(job), jobAccounts, uintptr(unsafe.Pointer(&a)), unsafe.Sizeof(a), 0) != nil {
		return 0
	}
	return int(a.active)
}
