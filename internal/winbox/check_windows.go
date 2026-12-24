package winbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"nirmint/internal/agentname"
	"nirmint/internal/fsx"
)

// Check tries the box out for real, with folders and a command of its own: nil means that it works and holds. Before that it
// finishes what a power cut left half done in the folders. The agent calls it when it starts; agent is the agent's own folder.
func Check(ctx context.Context, agent string) error {
	agentHome.Lock()
	agentHome.path = agent
	agentHome.Unlock()
	if err := kept.resume(ctx); err != nil {
		return broken("the folders of the bots", err)
	}
	sweep()
	if err := tryOut(ctx); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return broken("the self-test", err)
	}
	return nil
}

// sweep removes the folders for temporary files of an agent that ended before it could do that.
func sweep() {
	found, _ := filepath.Glob(filepath.Join(os.TempDir(), workshopName+"*"))
	for _, dir := range found {
		number, _, _ := strings.Cut(strings.TrimPrefix(filepath.Base(dir), workshopName), "-")
		if pid, err := strconv.Atoi(number); err == nil && pid != os.Getpid() && !alive(uint32(pid)) {
			os.RemoveAll(dir)
		}
	}
}

func alive(pid uint32) bool {
	h, err := syscall.OpenProcess(syscall.SYNCHRONIZE, false, pid)
	if err != nil {
		return errors.Is(err, os.ErrPermission)
	}
	defer syscall.CloseHandle(h)
	e, _ := syscall.WaitForSingleObject(h, 0)
	return e != syscall.WAIT_OBJECT_0
}

// trial is one thing that the self-test does inside the box, and what must come out.
type trial struct {
	Do, With string
	Must     syscall.Errno // 0: it must work
	what     string
}

const tryName = agentname.Command + "-box-try"

func init() {
	if len(os.Args) < 2 || os.Args[1] != tryName {
		return
	}
	if len(os.Args) == 2 {
		tryInside(os.Stdin, os.Stdout)
	} else {
		time.Sleep(startTime) // it is left behind, see leaveBehind
	}
	os.Exit(0)
}

const errNoLogon syscall.Errno = 1312 // Windows keeps no passwords for this logon session

// tryOut makes three folders: one to work in, one that is hidden and one beside them.
func tryOut(ctx context.Context) error {
	base, err := os.MkdirTemp(os.TempDir(), fmt.Sprintf("%s%d-check-", workshopName, os.Getpid()))
	if err != nil {
		return err
	}
	defer patiently(func() error { return os.RemoveAll(base) }, func(error) bool { return true })
	work, hidden, beside := filepath.Join(base, "work"), filepath.Join(base, "hidden"), filepath.Join(base, "beside")
	for _, dir := range []string{work, hidden, beside} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("words"), 0o600); err != nil {
			return err
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if p, s, err := (windowsDisk{}).open(exe); err != nil {
		return err
	} else {
		r, err := s.rights()
		s.close()
		if exe = p.path; err != nil || r.hidden() { // this program lies in the agent's own folder: a copy does as well
			copied := filepath.Join(work, "try.exe")
			if err := copyFile(exe, copied); err != nil {
				return err
			}
			Wrote(copied)
			exe = copied
		}
	}
	const no = syscall.ERROR_ACCESS_DENIED
	list := []trial{
		{"read", filepath.Join(work, "a.txt"), 0, "a command cannot read its own folder"},
		{"change", filepath.Join(work, "a.txt"), 0, "a command cannot change a file in its own folder"},
		{"make", filepath.Join(work, "b.txt"), 0, "a command cannot make a file in its own folder"},
		{"read", filepath.Join(hidden, "a.txt"), no, "a command can read a hidden file"},
		{"list", hidden, no, "a command can list a hidden folder"},
		{"rights", hidden, no, "a command can open a hidden folder"},
		{"change", filepath.Join(beside, "a.txt"), no, "a command can change a file beside its folder"},
		{"make", filepath.Join(beside, "b.txt"), no, "a command can make a file beside its folder"},
		{"end", strconv.Itoa(os.Getpid()), no, "a command can end this agent"},
		{"window", "", 0, "a command cannot use a screen of its own"},
		{"screen", "", no, "a command can reach the person's screen"},
		{"desktop", "", no, "a command can use the person's desktop program"},
		{"password", "", errNoLogon, "a command can reach the person's password store"},
		{"child", "", 0, "a command cannot start another program"},
	}
	ask, err := json.Marshal(list)
	if err != nil {
		return err
	}
	k := &keeper{disk: windowsDisk{}, list: func() string { return filepath.Join(base, "list", "box.json") }, refuse: isSystemFolder}
	var out, bad bytes.Buffer
	p, err := k.start(Rules{Dir: work, Write: []string{work}, Hide: []string{hidden}, Network: true}, exe, []string{tryName}, os.Environ(), bytes.NewReader(ask), &out, &bad)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { p.Kill() })
	defer stop()
	slow := time.AfterFunc(startTime, func() { p.Kill() })
	defer slow.Stop()
	if code, err := p.Wait(); err != nil || code != 0 {
		return fmt.Errorf("a command ended with %d (%v): %.300s", code, err, bad.String())
	}
	var answers []answer
	if err := json.Unmarshal(out.Bytes(), &answers); err != nil || len(answers) != len(list) {
		return fmt.Errorf("a command said %.300q", out.String())
	}
	for i, t := range list {
		if got := answers[i]; got.Number != t.Must {
			return fmt.Errorf("%s (Windows answered %d, not %d)", t.what, uint32(got.Number), uint32(t.Must))
		}
	}
	if left := answers[len(answers)-1].PID; alive(left) {
		return errors.New("a program that a command left behind still runs")
	}
	return nil
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fsx.FilePerm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

type answer struct {
	Number syscall.Errno
	PID    uint32
}

// tryInside runs in the box.
func tryInside(in io.Reader, out io.Writer) {
	var list []trial
	if json.NewDecoder(in).Decode(&list) != nil {
		return
	}
	var answers []answer
	for _, t := range list {
		var a answer
		var err error
		if t.Do == "child" {
			a.PID, err = leaveBehind()
		} else {
			err = tryOne(t.Do, t.With)
		}
		if a.Number = errno(err); err != nil && a.Number == 0 {
			a.Number = syscall.EINVAL
		}
		answers = append(answers, a)
	}
	json.NewEncoder(out).Encode(answers)
}

func tryOne(do, with string) error {
	open := func(rights, how uint32) error {
		h, err := syscall.CreateFile(wide(`\\?\`+with), rights, shareAll, nil, how, syscall.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err == nil {
			syscall.CloseHandle(h)
		}
		return err
	}
	switch do {
	case "read", "list":
		return open(readFileData, syscall.OPEN_EXISTING)
	case "rights":
		return open(seeRights, syscall.OPEN_EXISTING)
	case "change":
		return open(makeInFolder, syscall.OPEN_EXISTING) // the same number: write into a file
	case "make":
		return open(syscall.GENERIC_WRITE, syscall.CREATE_NEW)
	case "end":
		pid, _ := strconv.Atoi(with)
		h, err := syscall.OpenProcess(syscall.PROCESS_TERMINATE, false, uint32(pid))
		if err == nil {
			syscall.CloseHandle(h)
		}
		return err
	case "window":
		return user32.Load() // it goes to its screen now
	case "screen":
		for _, right := range []uintptr{0x4, 0x200} { // the clipboard, a picture of the screen
			h, err := call(user32.NewProc("OpenWindowStationW"), uintptr(unsafe.Pointer(wide("WinSta0"))), 0, right)
			if h != 0 {
				return nil
			} else if errno(err) != syscall.ERROR_ACCESS_DENIED {
				return err
			}
		}
		return syscall.ERROR_ACCESS_DENIED
	case "desktop":
		// The person's desktop program starts whatever it is told to, and that would be outside every box. It runs already, so it
		// answers at once or never.
		reached := make(chan bool, 1)
		go func() {
			runtime.LockOSThread()
			call(coInitialize, 0, 2)
			var object *byte
			const inAnotherProgram = 4
			r, _ := call(coCreateInstance, uintptr(unsafe.Pointer(&desktopProgram)), 0, inAnotherProgram, uintptr(unsafe.Pointer(&anyObject)), uintptr(unsafe.Pointer(&object)))
			reached <- int32(r) >= 0
		}()
		select {
		case yes := <-reached:
			if yes {
				return nil
			}
		case <-time.After(startTime / 3):
		}
		return syscall.ERROR_ACCESS_DENIED // or there is none
	case "password":
		var found *byte
		return yes(advapi32.NewProc("CredReadW"), uintptr(unsafe.Pointer(wide(tryName))), 1, 0, uintptr(unsafe.Pointer(&found)))
	}
	return errors.New("the self-test does not know " + do)
}

// Numbers of objects, as Windows keeps them.
var (
	desktopProgram = syscall.GUID{Data1: 0xC08AFD90, Data2: 0xF2A1, Data3: 0x11D1, Data4: [8]byte{0x84, 0x55, 0x00, 0xA0, 0xC9, 0x1F, 0x38, 0x80}}
	anyObject      = syscall.GUID{Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}
)

// leaveBehind starts a program that goes on when the command has ended.
func leaveBehind() (uint32, error) {
	exe, err := os.Executable()
	if err != nil {
		return 0, err
	}
	cmd := exec.Command(exe, tryName, "stay")
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	return uint32(cmd.Process.Pid), nil
}
