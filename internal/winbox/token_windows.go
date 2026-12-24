package winbox

import (
	"encoding/binary"
	"errors"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"unsafe"
)

// Who a program is: its token says for whom it runs, in which groups, on which level, and what is taken away from it.

const (
	tokenUser, tokenGroups, tokenDefaultList, tokenLevel = 1, 2, 6, 25

	system    = "S-1-5-18"
	everyone  = "S-1-1-0"
	allRights = 0x10000000
	groupIsOf = 0xC0000000 // the group is the number of one logon
)

// identity is what a token says about its owner.
type identity struct {
	user   string   // the account
	logons []string // the logon that it comes from. A logon with made-up credentials keeps the one it was made in too
	level  int
}

// person is who this program itself is.
var person = sync.OnceValue(func() identity {
	t, err := ownToken()
	if err != nil {
		return identity{}
	}
	defer t.Close()
	who, _ := identify(t)
	return who
})

func ownToken() (t syscall.Token, err error) {
	self, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0, err
	}
	err = syscall.OpenProcessToken(self, syscall.TOKEN_DUPLICATE|syscall.TOKEN_QUERY|syscall.TOKEN_ASSIGN_PRIMARY|syscall.TOKEN_ADJUST_DEFAULT, &t)
	return t, err
}

func tokenPart(t syscall.Token, part uint32) ([]byte, error) {
	b := make([]byte, 256)
	for {
		var n uint32
		err := syscall.GetTokenInformation(t, part, &b[0], uint32(len(b)), &n)
		if err == nil {
			return b[:n], nil
		} else if int(n) <= len(b) {
			return nil, err
		}
		b = make([]byte, n)
	}
}

type group struct {
	number string
	flags  uint32
}

// groupsIn reads one or more numbers with their flags. Windows puts the numbers behind the list and points to them.
func groupsIn(b []byte, at, n int) (list []group, err error) {
	begin := uintptr(unsafe.Pointer(&b[0]))
	for ; n > 0; n, at = n-1, at+16 {
		if at+16 > len(b) {
			return nil, errors.New("the token is damaged")
		}
		where := uintptr(binary.LittleEndian.Uint64(b[at:])) - begin
		if where > uintptr(len(b)) {
			return nil, errors.New("the token is damaged")
		}
		number, ok := numberText(b[where:])
		if !ok {
			return nil, errors.New("the token is damaged")
		}
		list = append(list, group{number, binary.LittleEndian.Uint32(b[at+8:])})
	}
	return list, nil
}

func groupsOf(t syscall.Token) ([]group, error) {
	b, err := tokenPart(t, tokenGroups)
	if err != nil {
		return nil, err
	}
	return groupsIn(b, 8, int(binary.LittleEndian.Uint32(b)))
}

func identify(t syscall.Token) (who identity, err error) {
	b, err := tokenPart(t, tokenUser)
	if err != nil {
		return who, err
	}
	one, err := groupsIn(b, 0, 1)
	if err != nil {
		return who, err
	}
	who.user = one[0].number
	groups, err := groupsOf(t)
	if err != nil {
		return who, err
	}
	for _, g := range groups {
		if g.flags&groupIsOf == groupIsOf {
			who.logons = append(who.logons, g.number)
		}
	}
	if b, err = tokenPart(t, tokenLevel); err != nil {
		return who, err
	}
	if one, err = groupsIn(b, 0, 1); err != nil {
		return who, err
	}
	who.level = entry{who: one[0].number}.level()
	return who, nil
}

// boxToken is a copy of our own token with which a command can
//
//   - change only what carries one of its numbers and lies on its level (1 no privileges, 4 no administrator, 8 "two checks for
//     every change": once for the person, once for the numbers in the second list alone);
//   - read nothing that is marked as hidden: such things are marked one level above it;
//   - see nothing of the person's screen: the number of the person's logon opens it, so that one only counts for denying.
//
// own is the number of this logon, persons are the ones of the person's.
func boxToken(numbers []string, own string, persons []string) (box syscall.Token, err error) {
	t, err := ownToken()
	if err != nil {
		return 0, err
	}
	defer t.Close()
	groups, err := groupsOf(t)
	if err != nil {
		return 0, err
	}
	var off, only []syscall.SIDAndAttributes
	for _, g := range groups {
		if g.number == "S-1-5-32-544" || g.number == "S-1-5-114" || slices.Contains(persons, g.number) {
			off = append(off, syscall.SIDAndAttributes{Sid: sidOf(g.number)})
		}
	}
	// Everyone: without it nothing can be written to NUL, and hardly any program starts. The own logon: PowerShell needs it.
	for _, n := range append([]string{everyone, own}, numbers...) {
		only = append(only, syscall.SIDAndAttributes{Sid: sidOf(n)})
	}
	var first *syscall.SIDAndAttributes
	if len(off) > 0 {
		first = &off[0]
	}
	err = yes(createRestrictedToken, uintptr(t), 1|4|8, uintptr(len(off)), uintptr(unsafe.Pointer(first)), 0, 0,
		uintptr(len(only)), uintptr(unsafe.Pointer(&only[0])), uintptr(unsafe.Pointer(&box)))
	runtime.KeepAlive(off)
	runtime.KeepAlive(only)
	if err != nil {
		return 0, err
	}
	defer func() {
		if err != nil {
			box.Close()
		}
	}()
	number := levelNumber(boxLevel)
	level := syscall.SIDAndAttributes{Sid: sidOf(number), Attributes: 0x20}
	if err = yes(setTokenInformation, uintptr(box), tokenLevel, uintptr(unsafe.Pointer(&level)), unsafe.Sizeof(level)+uintptr(len(numberBytes(number)))); err != nil {
		return 0, err
	}
	// The rights on what it makes without saying whose it is, for example its programs: the person may end them, another box may
	// not touch them. So the person's account is not in the list, only the person's logon, which no box has.
	var list []entry
	for _, who := range append([]string{system, own}, persons...) {
		list = append(list, newEntry(allowEntry, 0, allRights, who))
	}
	b := listBytes(2, list)
	usual := &b[0]
	if err = yes(setTokenInformation, uintptr(box), tokenDefaultList, uintptr(unsafe.Pointer(&usual)), unsafe.Sizeof(usual)); err != nil {
		return 0, err
	}
	return box, nil
}

func sidOf(number string) *syscall.SID {
	return (*syscall.SID)(unsafe.Pointer(&numberBytes(number)[0]))
}

// shield closes our own program for everything on a lower level: a command can neither end it nor look into it.
func shield(level int) error {
	self, err := syscall.GetCurrentProcess()
	if err != nil {
		return err
	}
	return writeObjectRights(self, rights{object: true, labels: []entry{newLabel(0, noChange|noRead|noRun, min(level, 0x3000))}}, false, true)
}

// closedScreen makes a screen that nobody sees, with a clipboard of its own, and says its name. The command gets no right to
// change settings there or to log the person off.
func closedScreen(own string, persons []string) (string, error) {
	const all, desktop = 0x37F | seeRights, 0x1FF | seeRights
	guarded := func(may uint32) *security {
		list := []entry{newEntry(allowEntry, 0, allRights, system), newEntry(allowEntry, 0, may, own)}
		for _, who := range persons {
			list = append(list, newEntry(allowEntry, 0, allRights, who))
		}
		const low = 0x1000 // the label that Windows gives to the person's screen too
		return newSecurity(rights{object: true, control: listThere, labels: []entry{newLabel(0, noChange, low)}, list: list})
	}
	before, _ := call(getProcessWindowStation)
	s := guarded(all &^ (changeSettings | logOff))
	h, err := call(createWindowStation, 0, 0, all, uintptr(unsafe.Pointer(s)))
	runtime.KeepAlive(s)
	if h == 0 {
		return "", err
	}
	name := make([]uint16, 256)
	var n uint32
	if err := yes(getUserObjectInformation, h, 2, uintptr(unsafe.Pointer(&name[0])), uintptr(2*len(name)), uintptr(unsafe.Pointer(&n))); err != nil {
		return "", err
	}
	if err := yes(setProcessWindowStation, h); err != nil { // a desktop is made where the program is
		return "", err
	}
	defer call(setProcessWindowStation, before)
	s = guarded(desktop)
	d, err := call(createDesktop, uintptr(unsafe.Pointer(wide("box"))), 0, 0, 0, desktop, uintptr(unsafe.Pointer(s)))
	runtime.KeepAlive(s)
	if d == 0 {
		return "", err
	}
	return text(name) + `\box`, nil
}

const changeSettings, logOff = 0x10, 0x40 // rights on a screen

// room is where a program starts: with which token, on which screen, in which job.
type room struct {
	token  syscall.Token
	screen string
	job    syscall.Handle
}

// Attributes of a new program.
const (
	onlyTheseHandles = 0x20002
	inThisJob        = 0x2000D
)

// launch starts a program inside. Only its input, output and error output go over to it, and it is in the job from its first
// moment on.
func launch(where room, program, line, dir string, env []uint16, std [3]syscall.Handle) (syscall.Handle, uint32, error) {
	si := &struct {
		syscall.StartupInfo
		attributes *byte
	}{}
	si.Cb = uint32(unsafe.Sizeof(*si))
	si.Desktop = wide(where.screen)
	si.Flags, si.StdInput, si.StdOutput, si.StdErr = syscall.STARTF_USESTDHANDLES, std[0], std[1], std[2]
	var size uintptr
	call(initializeAttributes, 0, 2, 0, uintptr(unsafe.Pointer(&size)))
	if size == 0 {
		return 0, 0, errors.New("the attributes of a new program have no size")
	}
	list := make([]byte, size)
	if err := yes(initializeAttributes, uintptr(unsafe.Pointer(&list[0])), 2, 0, uintptr(unsafe.Pointer(&size))); err != nil {
		return 0, 0, err
	}
	var handles []syscall.Handle
	for _, h := range std {
		if !slices.Contains(handles, h) {
			handles = append(handles, h)
		}
	}
	jobs := []syscall.Handle{where.job}
	if err := yes(updateAttribute, uintptr(unsafe.Pointer(&list[0])), 0, onlyTheseHandles, uintptr(unsafe.Pointer(&handles[0])), uintptr(len(handles))*unsafe.Sizeof(handles[0]), 0, 0); err != nil {
		return 0, 0, err
	}
	if err := yes(updateAttribute, uintptr(unsafe.Pointer(&list[0])), 0, inThisJob, uintptr(unsafe.Pointer(&jobs[0])), unsafe.Sizeof(jobs[0]), 0, 0); err != nil {
		return 0, 0, err
	}
	si.attributes = &list[0]
	command := append(letters(line), 0) // Windows writes into it
	const noWindow, withAttributes = 0x08000000, 0x80000
	var pi syscall.ProcessInformation
	err := syscall.CreateProcessAsUser(where.token, wide(program), &command[0], nil, nil, true, noWindow|withAttributes|syscall.CREATE_UNICODE_ENVIRONMENT,
		&env[0], wide(dir), &si.StartupInfo, &pi)
	runtime.KeepAlive(list)
	runtime.KeepAlive(handles)
	runtime.KeepAlive(jobs)
	if err != nil {
		return 0, 0, err
	}
	syscall.CloseHandle(pi.Thread)
	return pi.Process, pi.ProcessId, nil
}
