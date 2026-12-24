package winbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"nirmint/internal/agentname"
	"nirmint/internal/phonetext"
)

// The rights that this agent gave to folders, for all its bots.
var kept = &keeper{disk: windowsDisk{}, list: listPath, refuse: isSystemFolder}

var agentHome struct {
	sync.Mutex
	path string // what Check was told
}

func listPath() string {
	agentHome.Lock()
	defer agentHome.Unlock()
	if agentHome.path == "" {
		agentHome.path = agentname.DefaultHome()
	}
	return filepath.Join(agentHome.path, "state", "windows_box.json")
}

// Prepare gives and hides the folders of r before a command needs them, which takes a while for a big folder that is new.
// progress is told how much is done, and may be nil. Start does the same by itself.
func Prepare(ctx context.Context, r Rules, progress func(done, total int)) error {
	_, err := kept.prepare(ctx, r.Write, r.Hide, progress)
	return err
}

// Release takes back what was done to a work folder or a hidden folder, when its project is removed.
func Release(ctx context.Context, folder string, progress func(done, total int)) error {
	return kept.release(ctx, plainPath(folder), progress)
}

// Given are all folders whose rights were changed and not taken back.
func Given() ([]string, error) {
	f, err := kept.read()
	return slices.Concat(f.Work, f.Hidden), err
}

// Start runs a program in the box. args are without the program's name, env is its whole environment. The first command in a new
// folder waits until everything in it has its rights. Output goes on until the command and all that it started have ended.
func Start(r Rules, path string, args, env []string, stdin io.Reader, stdout, stderr io.Writer) (*Proc, error) {
	if !r.Network && !r.AcceptOpenNetwork {
		return nil, phonetext.Error(phonetext.WindowsBoxAccept.Text())
	}
	return kept.start(r, path, args, env, stdin, stdout, stderr)
}

// Proc is a command in the box.
type Proc struct {
	pid          int
	outer, inner syscall.Handle // the job of everything, and in it the one of the command, with the memory limit
	port         syscall.Handle // Windows' messages about the inner job
	heard        chan struct{}  // closed when all of them are read
	std          streams
	logon        string // the number of its logon session
	temp         string // a folder for its temporary files, "" when it brought its own
	limit        int64

	mu     sync.Mutex
	killed bool
	used   int64 // memory, once it wanted more than its limit. Never less than that

	ended chan struct{}
	code  int
	err   error
}

// PID is the number of the command itself.
func (p *Proc) PID() int { return p.pid }

// Wait waits until the command and everything it started have ended and all output is written. A command that ended by itself has
// no error, whatever its exit code is.
func (p *Proc) Wait() (exitCode int, err error) {
	<-p.ended
	return p.code, p.err
}

// Kill ends the command and everything that it started. After its end it does nothing.
func (p *Proc) Kill() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.outer == 0 {
		return nil
	}
	p.killed = true
	return yes(terminateJobObject, uintptr(p.outer), 1)
}

// ready prepares this program itself for running commands, once.
var ready = sync.OnceValue(func() error {
	own := person()
	if own.user == "" || len(own.logons) == 0 {
		return errors.New("this program does not know for whom it runs")
	}
	if err := shield(own.level); err != nil {
		return err
	}
	holdShells()
	return nil
})

func (k *keeper) start(r Rules, path string, args, env []string, stdin io.Reader, stdout, stderr io.Writer) (_ *Proc, err error) {
	path = plainPath(path)
	if _, err := os.Stat(path); err != nil {
		return nil, cannotStart(path, err)
	}
	if info, err := os.Stat(r.Dir); err != nil || !info.IsDir() {
		return nil, phonetext.Error(phonetext.WindowsBoxMissing.Text(r.Dir))
	}
	system := knownFolder(neverIn[0])
	program, line, err := commandLine(path, args, system)
	if err != nil {
		return nil, cannotStart(path, err)
	}
	if err := ready(); err != nil {
		return nil, broken("this program", err)
	}
	numbers, err := k.prepare(context.Background(), r.Write, r.Hide, nil)
	if err != nil {
		return nil, err
	}

	p := &Proc{limit: r.MemoryMax, ended: make(chan struct{})}
	defer func() {
		if err != nil {
			p.close()
		}
	}()
	env, number, err := p.workshop(k, r, env)
	if err != nil {
		return nil, broken("a folder for temporary files", err)
	}
	if number != "" {
		numbers = append(numbers, number)
	}
	block, err := environment(env, system)
	if err != nil {
		return nil, cannotStart(path, err)
	}
	if err := p.std.open(stdin, stdout, stderr); err != nil {
		return nil, broken("its input and output", err)
	}
	if err := p.jobs(); err != nil {
		return nil, broken("its job", err)
	}
	reports, err := p.order(order{Program: []byte(program), Line: []byte(line), Dir: []byte(plainPath(r.Dir)), Env: block, Numbers: numbers,
		Persons: person().logons}, system)
	if err != nil {
		return nil, err
	}
	first, err := reports.next()
	if err != nil {
		reports.close()
		return nil, broken("its helper", err)
	}
	if first.PID == 0 {
		reports.close()
		return nil, p.notStarted(path, first)
	}
	p.pid, p.logon = int(first.PID), first.Logon
	p.std.begin()
	go p.watch(reports)
	return p, nil
}

// workshop gives the command a folder of its own for temporary files, unless its environment names one that it may change. The
// person's own is open to all programs of the person, and PowerShell runs only half when it cannot write to it.
func (p *Proc) workshop(k *keeper, r Rules, env []string) (_ []string, number string, err error) {
	its := func(path string) bool {
		return slices.ContainsFunc(r.Write, func(w string) bool { return same(path, w) || inside(path, w) })
	}
	tmp, temp := variable(env, "TMP"), variable(env, "TEMP")
	if (tmp != "" || temp != "") && (tmp == "" || its(tmp)) && (temp == "" || its(temp)) {
		if temp == "" {
			temp = tmp
		}
		return append(slices.Clone(env), "TEMP="+temp, "TMP="+temp), "", nil
	}
	at, s, err := k.disk.open(os.TempDir())
	if err != nil {
		return nil, "", err
	}
	s.close()
	f, err := k.read()
	if err != nil {
		return nil, "", err
	}
	if f.hides(at.path) {
		if len(r.Write) == 0 {
			return nil, "", fmt.Errorf("%s is hidden from the commands of bots", at.path)
		}
		at.path = r.Write[0]
	}
	if p.temp, err = os.MkdirTemp(at.path, fmt.Sprintf("%s%d-", workshopName, os.Getpid())); err != nil {
		return nil, "", err
	}
	at, s, err = k.disk.open(p.temp)
	if err != nil {
		return nil, "", err
	}
	defer s.close()
	give, err := s.rights()
	if err != nil {
		return nil, "", err
	}
	give.give(at.number, changeRight|deleteIn, true, true, func(string) bool { return false })
	give.lower(true, true)
	if err := s.change(give, true, true); err != nil {
		return nil, "", err
	}
	return append(slices.Clone(env), "TEMP="+at.path, "TMP="+at.path), at.number, nil
}

const workshopName = agentname.Command + "-box-"

// jobs makes the two jobs. The helper is only in the outer one, so its own memory does not count.
func (p *Proc) jobs() (err error) {
	if p.outer, err = newJob(0); err != nil {
		return err
	}
	if p.inner, err = newJob(p.limit); err != nil {
		return err
	}
	if p.port, err = syscall.CreateIoCompletionPort(syscall.InvalidHandle, 0, 0, 1); err != nil {
		return err
	}
	to := struct {
		key  uintptr
		port syscall.Handle
	}{1, p.port}
	if err := yes(setJobObject, uintptr(p.inner), jobMessages, uintptr(unsafe.Pointer(&to)), unsafe.Sizeof(to)); err != nil {
		return err
	}
	p.heard = make(chan struct{})
	go p.listen()
	return nil
}

// listen reads what Windows says about the command's job. When the family wants more memory than it may have, all of it ends.
func (p *Proc) listen() {
	defer close(p.heard)
	for {
		var message uint32
		var key, about uintptr
		if yes(getQueuedMessage, uintptr(p.port), uintptr(unsafe.Pointer(&message)), uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&about)), syscall.INFINITE) != nil {
			return
		}
		switch message {
		case messageEnd:
			return
		case messageMemory:
			p.mu.Lock()
			if p.used == 0 && p.outer != 0 {
				p.used = max(most(p.inner), p.limit)
				yes(terminateJobObject, uintptr(p.outer), 1)
			}
			p.mu.Unlock()
		}
	}
}

// secondLogon starts the helper in a logon session of its own. The name and the password are made up: Windows would only show
// them to other computers, and does not check them. It is a variable because Wine, where the tests rehearse, has no such logon.
var secondLogon = func(exe, name, dir string, env []uint16, in, out syscall.Handle) (syscall.Handle, error) {
	line := append(letters(`"`+name+`"`), 0)
	si := &syscall.StartupInfo{Flags: syscall.STARTF_USESTDHANDLES, StdInput: in, StdOutput: out, StdErr: out}
	si.Cb = uint32(unsafe.Sizeof(*si))
	pi := &syscall.ProcessInformation{}
	const onlyForOtherComputers, noWindow = 2, 0x08000000
	err := yes(createProcessWithLogon, uintptr(unsafe.Pointer(wide("nobody"))), uintptr(unsafe.Pointer(wide("nirmint-box"))), uintptr(unsafe.Pointer(wide("no password"))),
		onlyForOtherComputers, uintptr(unsafe.Pointer(wide(exe))), uintptr(unsafe.Pointer(&line[0])), noWindow|syscall.CREATE_UNICODE_ENVIRONMENT,
		uintptr(unsafe.Pointer(&env[0])), uintptr(unsafe.Pointer(wide(dir))), uintptr(unsafe.Pointer(si)), uintptr(unsafe.Pointer(pi)))
	if err != nil {
		return 0, err
	}
	syscall.CloseHandle(pi.Thread)
	return pi.Process, nil
}

// order starts the helper, puts it into the outer job, hands the command's input and output over and tells it what to do.
func (p *Proc) order(o order, system string) (*reports, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, broken("its helper", err)
	}
	in, tell, err := os.Pipe()
	if err != nil {
		return nil, broken("its helper", err)
	}
	from, out, err := os.Pipe()
	if err != nil {
		in.Close()
		tell.Close()
		return nil, broken("its helper", err)
	}
	r := &reports{from: from, tell: tell}
	r.lines = json.NewDecoder(io.TeeReader(from, &r.said))
	env, _ := environment(nil, system)
	for _, f := range []*os.File{in, out} {
		syscall.SetHandleInformation(syscall.Handle(f.Fd()), syscall.HANDLE_FLAG_INHERIT, 1)
	}
	helper, err := secondLogon(exe, helperName, system+`\System32`, env, syscall.Handle(in.Fd()), syscall.Handle(out.Fd()))
	in.Close()
	out.Close()
	if err != nil {
		r.close()
		if slices.Contains([]syscall.Errno{1058, 1060, 1062, 1068, 1069, 1075}, errno(err)) { // switched off, not there, not running, cannot begin
			return nil, fmt.Errorf("%w%w", phonetext.Error(phonetext.WindowsBoxService.Text()), silent{err, err})
		}
		return nil, broken("a logon session of its own", err)
	}
	defer syscall.CloseHandle(helper)
	give := func() error {
		if err := yes(assignProcessToJob, uintptr(p.outer), uintptr(helper)); err != nil {
			syscall.TerminateProcess(helper, 1)
			return err
		}
		// It may take a while when an antivirus program looks at this program first, but not for ever.
		r.slow = time.AfterFunc(startTime, func() { yes(terminateJobObject, uintptr(p.outer), 1) })
		self, err := syscall.GetCurrentProcess()
		if err != nil {
			return err
		}
		over := func(h syscall.Handle, forTheCommand bool) (there syscall.Handle, err error) {
			err = syscall.DuplicateHandle(self, h, helper, &there, 0, forTheCommand, syscall.DUPLICATE_SAME_ACCESS)
			return there, err
		}
		for i, h := range p.std.its {
			if i == 2 && h == p.std.its[1] {
				o.Std[2] = o.Std[1]
			} else if o.Std[i], err = over(h, true); err != nil {
				return err
			}
		}
		if o.Job, err = over(p.inner, false); err != nil {
			return err
		}
		return json.NewEncoder(tell).Encode(o)
	}
	if err := give(); err != nil {
		r.close()
		return nil, broken("its helper", err)
	}
	return r, nil
}

const startTime = 30 * time.Second

// reports is what the helper says.
type reports struct {
	from, tell *os.File
	lines      *json.Decoder
	said       bytes.Buffer
	slow       *time.Timer
}

func (r *reports) next() (one report, err error) {
	err = r.lines.Decode(&one)
	if r.slow != nil && !r.slow.Stop() && err != nil {
		err = fmt.Errorf("it was not ready after %s", startTime)
	} else if err != nil && r.said.Len() > 0 {
		err = fmt.Errorf("it said %.300q", r.said.String())
	} else if err != nil {
		err = errors.New("it ended without a word")
	}
	r.slow = nil
	r.said.Reset()
	return one, err
}

func (r *reports) close() {
	if r.slow != nil {
		r.slow.Stop()
	}
	r.from.Close()
	r.tell.Close()
}

// watch waits for the command's end and ends what it left behind.
func (p *Proc) watch(r *reports) {
	last, err := r.next()
	r.close()
	p.close()
	p.mu.Lock()
	defer p.mu.Unlock()
	defer close(p.ended)
	switch itself := err == nil && last.Ended; {
	case p.used > 0 && !(itself && last.Exit == 0):
		p.code, p.err = -1, &MemoryError{Used: p.used, Limit: p.limit}
	case itself:
		p.code, p.err = int(last.Exit), p.std.err()
	case p.killed:
		p.code, p.err = -1, ErrKilled
	default:
		p.code, p.err = -1, errors.New("the command's helper was ended by another program, and the command with it")
	}
}

// close ends everything in the jobs, waits until it is gone, and gives back what the box used.
func (p *Proc) close() {
	if p.outer != 0 {
		yes(terminateJobObject, uintptr(p.outer), 1)
		for begin := time.Now(); running(p.outer) > 0 && time.Since(begin) < 5*time.Second; {
			time.Sleep(2 * time.Millisecond)
		}
		endLogon(p.logon)
	}
	if p.heard != nil { // the messages come one after the other, so after this one there are no more about the command
		yes(postQueuedMessage, uintptr(p.port), messageEnd, 0, 0)
		<-p.heard
	}
	p.mu.Lock()
	for _, h := range []*syscall.Handle{&p.port, &p.inner, &p.outer} {
		if *h != 0 {
			syscall.CloseHandle(*h)
			*h = 0
		}
	}
	p.mu.Unlock()
	p.std.close()
	if p.temp != "" {
		patiently(func() error { return os.RemoveAll(p.temp) }, func(error) bool { return true })
	}
}

// Input and output.

// streams are the command's input, output and error output. A file goes over as it is; for anything else there is a pipe and
// somebody who copies.
type streams struct {
	its    [3]syscall.Handle
	give   []*os.File // the command's ends: closed here once it has them
	input  *os.File   // our end of its input
	from   io.Reader
	copies []*copying
	done   sync.WaitGroup
}

type copying struct {
	from *os.File
	to   io.Writer
	err  error
}

func (s *streams) open(stdin io.Reader, stdout, stderr io.Writer) error {
	null := func(how int) (syscall.Handle, error) {
		f, err := os.OpenFile(os.DevNull, how, 0)
		if err != nil {
			return 0, err
		}
		s.give = append(s.give, f)
		return syscall.Handle(f.Fd()), nil
	}
	var err error
	switch in := stdin.(type) {
	case nil:
		s.its[0], err = null(os.O_RDONLY)
	case *os.File:
		s.its[0] = syscall.Handle(in.Fd())
	default:
		r, w, e := os.Pipe()
		if err = e; err == nil {
			s.its[0], s.give, s.input, s.from = syscall.Handle(r.Fd()), append(s.give, r), w, in
		}
	}
	if err != nil {
		return err
	}
	for i, out := range []io.Writer{stdout, stderr} {
		switch f := out.(type) {
		case nil:
			s.its[1+i], err = null(os.O_WRONLY)
		case *os.File:
			s.its[1+i] = syscall.Handle(f.Fd())
		default:
			if i == 1 && equal(stdout, stderr) { // both into the same writer, one after the other
				s.its[2] = s.its[1]
				continue
			}
			r, w, e := os.Pipe()
			if err = e; err == nil {
				s.its[1+i], s.give, s.copies = syscall.Handle(w.Fd()), append(s.give, w), append(s.copies, &copying{from: r, to: out})
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func equal(a, b io.Writer) bool {
	defer func() { recover() }() // writers that cannot be compared are not the same
	return a == b
}

// begin copies, once the command has its ends.
func (s *streams) begin() {
	for _, f := range s.give {
		f.Close()
	}
	s.give = nil
	if s.input != nil {
		go func(to *os.File, from io.Reader) {
			io.Copy(to, from)
			to.Close()
		}(s.input, s.from)
	}
	for _, c := range s.copies {
		s.done.Add(1)
		go func() {
			defer s.done.Done()
			_, c.err = io.Copy(c.to, c.from)
			c.from.Close() // so a command does not wait for ever for a writer that has given up
		}()
	}
}

// close waits until all output is copied. Whatever wrote it has ended.
func (s *streams) close() {
	if s.give != nil { // it never began
		for _, f := range s.give {
			f.Close()
		}
		for _, c := range s.copies {
			c.from.Close()
		}
	}
	if s.input != nil {
		s.input.Close()
	}
	s.done.Wait()
}

func (s *streams) err() error {
	for _, c := range s.copies {
		if c.err != nil {
			return c.err
		}
	}
	return nil
}

// What went wrong, in words.

func errno(err error) (n syscall.Errno) {
	errors.As(err, &n)
	return n
}

// broken says that a part of the box cannot be made, so the command does not run.
func broken(part string, err error) error {
	reason := phonetext.Verbatim(part + ": " + err.Error())
	return fmt.Errorf("%w%w", phonetext.Error(phonetext.WindowsBoxFailed.Text(reason)), silent{err, err})
}

func cannotStart(path string, err error) error {
	n := errno(err)
	say := phonetext.WindowsBoxProgram.Text(path, phonetext.Verbatim(cause(err)))
	switch {
	case n == errVirus, n == errVirusGone, errors.Is(err, fs.ErrNotExist) && wrote.lately(path):
		say = phonetext.WindowsBoxAntivirus.Text(path)
	case n == errAdmin:
		say = phonetext.WindowsBoxAdmin.Text(path)
	}
	return fmt.Errorf("%w%w", phonetext.Error(say), silent{err, err})
}

// cause is an error without the path that Go puts in front of it.
func cause(err error) string {
	if p := (*fs.PathError)(nil); errors.As(err, &p) {
		err = p.Err
	}
	return strings.TrimRight(err.Error(), ".")
}

// notStarted is about a program that was there a moment ago.
func (p *Proc) notStarted(path string, r report) error {
	n := syscall.Errno(r.Number)
	if r.Failed != startStep {
		return broken("its "+r.Failed, errors.Join(errors.New(r.Reason)))
	}
	if n == errNoMemory && p.limit > 0 {
		return &MemoryError{Used: p.limit, Limit: p.limit}
	}
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		wrote.add(path)
		return cannotStart(path, err)
	}
	return cannotStart(path, n)
}

// Wrote tells the box that the agent just wrote a program. When it is gone before it starts, an antivirus program took it, and
// Start says so.
func Wrote(program string) { wrote.add(program) }

var wrote written

type written struct {
	sync.Mutex
	at map[string]time.Time
}

func (w *written) add(path string) {
	w.Lock()
	defer w.Unlock()
	if w.at == nil {
		w.at = map[string]time.Time{}
	}
	for p, t := range w.at {
		if time.Since(t) > antivirusTime {
			delete(w.at, p)
		}
	}
	w.at[fold(plainPath(path))] = time.Now()
}

func (w *written) lately(path string) bool {
	w.Lock()
	defer w.Unlock()
	t, ok := w.at[fold(plainPath(path))]
	return ok && time.Since(t) < antivirusTime
}

const antivirusTime = 10 * time.Minute
