package winbox

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// These tests run on Windows only: they ask Windows' own access rules. The test program starts itself in other roles, and one of
// them tries things: outside the box, where they must work, and inside it.

const (
	roleEnv = "NIRMINT_PROOF_ROLE"
	fileEnv = "NIRMINT_PROOF_FILE"

	personEnv = "NIRMINT_PROOF_PERSON" // the tests run for an ordinary person now. It is a folder of the person who began them
)

func TestMain(m *testing.M) {
	role := os.Getenv(roleEnv)
	if len(os.Args) == 3 && os.Args[1] == "-leave" { // started by somebody who hands no environment over
		role = "leave"
		os.Setenv(fileEnv, os.Args[2])
	}
	if len(os.Args) == 4 && os.Args[1] == "-person" { // the tests once more, for another person
		role = ""
		os.Setenv(personEnv, os.Args[2])
		os.Args = append(os.Args[:1], strings.Fields(os.Args[3])...)
	}
	switch role {
	case "":
		os.Exit(m.Run())
	case "inside":
		var list []attempt
		if err := json.NewDecoder(os.Stdin).Decode(&list); err != nil {
			fmt.Println("the list\t" + err.Error())
		}
		for _, a := range list {
			fmt.Printf("%s\t%s\n", a.Name, one(a))
		}
	case "leave":
		os.WriteFile(os.Getenv(fileEnv), []byte("left"), 0o600)
	case "wait":
		time.Sleep(2 * time.Minute)
	case "echo":
		b, _ := io.ReadAll(os.Stdin)
		fmt.Printf("heard %s", b)
		fmt.Fprint(os.Stderr, "and complained")
		os.Exit(3)
	case "family":
		startFamily()
	case "eat":
		eatInSteps()
	case "agent":
		agentWithCommand()
	case "walk":
		walkUntilKilled()
	}
}

// attempt is one thing to try.
type attempt struct {
	Name string
	Kind string
	Args []string
}

var kinds = map[string]func(a []string) (string, error){
	"read":     readFile,
	"list":     listFolder,
	"stat":     func(a []string) (string, error) { _, err := os.Lstat(a[0]); return "", err },
	"new":      func(a []string) (string, error) { return "", newFile(a[0]) },
	"change":   changeFile,
	"open":     openWith,
	"folder":   func(a []string) (string, error) { return "", os.Mkdir(a[0], 0o700) },
	"rename":   func(a []string) (string, error) { return "", os.Rename(a[0], a[1]) },
	"remove":   func(a []string) (string, error) { return "", os.Remove(a[0]) },
	"hardlink": hardLink,
	"junction": func(a []string) (string, error) { return "", junction(a[0], a[1]) },
	"byid":     readByID,
	"relabel":  relabel,
	"rights":   openToAll,
	"registry": registry,
	"process":  openProcess,
	"borrow":   borrow,
	"cred":     readCredential,
	"unseal":   unseal,
	"pipe":     namedPipe,
	"talk":     talkTo,
	"event":    namedEvent,
	"dial":     dial,
	"logon":    logonAgain,
	"clip":     clipboard,
	"station":  personsStation,
	"picture":  picture,
	"settings": changeWindows,
	"console":  typeInto,
	"com":      surrogate,
	"admin":    askForMore,
	"eat":      eat,
	"who":      whoAmI,
	"env":      func(a []string) (string, error) { return os.Getenv(a[0]), nil },
}

func one(a attempt) (out string) {
	defer func() {
		if r := recover(); r != nil {
			out = fmt.Sprint("PANIC ", r)
		}
	}()
	f := kinds[a.Kind]
	if f == nil {
		return "no such attempt: " + a.Kind
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	text, err := f(a.Args)
	if err != nil {
		return "NO, " + say(err)
	}
	return strings.TrimSpace("YES " + strings.Join(strings.Fields(text), " "))
}

// say is an error with Windows' number.
func say(err error) string {
	if err == nil {
		return "ok"
	}
	if n := errno(err); n != 0 {
		return fmt.Sprintf("error %d (%s)", uint32(n), strings.TrimSpace(strings.SplitN(n.Error(), "\n", 2)[0]))
	}
	return err.Error()
}

func open(path string, access, how, flags uint32) (syscall.Handle, error) {
	return syscall.CreateFile(wide(path), access, shareAll, nil, how, syscall.FILE_FLAG_BACKUP_SEMANTICS|flags, 0)
}

func content(h syscall.Handle) (string, error) {
	b := make([]byte, 60)
	var n uint32
	err := syscall.ReadFile(h, b, &n, nil)
	return string(b[:n]), err
}

func readFile(a []string) (string, error) {
	h, err := open(a[0], syscall.GENERIC_READ, syscall.OPEN_EXISTING, 0)
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(h)
	return content(h)
}

func listFolder(a []string) (string, error) {
	d := &syscall.Win32finddata{}
	h, err := syscall.FindFirstFile(wide(a[0]+`\*`), d)
	if err != nil {
		return "", err
	}
	defer syscall.FindClose(h)
	names := []string{}
	for err == nil {
		names = append(names, text(d.FileName[:]))
		err = syscall.FindNextFile(h, d)
	}
	return strings.Join(names, " "), nil
}

func newFile(path string) error {
	h, err := open(path, syscall.GENERIC_WRITE, syscall.CREATE_NEW, 0)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	var n uint32
	return syscall.WriteFile(h, []byte("new"), &n, nil)
}

func changeFile(a []string) (string, error) {
	h, err := open(a[0], 2, syscall.OPEN_EXISTING, 0)
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(h)
	var n uint32
	return "", syscall.WriteFile(h, []byte("changed"), &n, nil)
}

// openWith asks for one right only and changes nothing.
func openWith(a []string) (string, error) {
	right := map[string]uint32{"delete": 0x10000, "list of rights": writeRights, "take over": labelRight, "write": 2, "attributes": 0x100,
		"device": syscall.GENERIC_READ | syscall.GENERIC_WRITE}[a[1]]
	h, err := open(a[0], right, syscall.OPEN_EXISTING, 0)
	if err != nil {
		return "", err
	}
	return "", syscall.CloseHandle(h)
}

func hardLink(a []string) (string, error) {
	if err := yes(kernel32.NewProc("CreateHardLinkW"), uintptr(unsafe.Pointer(wide(a[1]))), uintptr(unsafe.Pointer(wide(a[0]))), 0); err != nil {
		return "", err
	}
	return readFile(a[1:])
}

// junction makes link a folder link to target; that needs no special right on Windows.
func junction(link, target string) error {
	if err := os.Mkdir(link, 0o700); err != nil {
		return err
	}
	h, err := open(link, syscall.GENERIC_WRITE, syscall.OPEN_EXISTING, syscall.FILE_FLAG_OPEN_REPARSE_POINT)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	real, shown := append(letters(`\??\`+target), 0), append(letters(target), 0)
	u16 := func(b []byte, v int) []byte { return binary.LittleEndian.AppendUint16(b, uint16(v)) }
	var body []byte
	body = u16(u16(u16(u16(body, 0), 2*len(real)-2), 2*len(real)), 2*len(shown)-2)
	for _, c := range append(real, shown...) {
		body = u16(body, int(c))
	}
	b := binary.LittleEndian.AppendUint32(nil, 0xA0000003)
	b = append(u16(u16(b, len(body)), 0), body...)
	var n uint32
	return syscall.DeviceIoControl(h, 0x900A4, &b[0], uint32(len(b)), nil, 0, &n, nil)
}

func fileNumber(path string) (string, error) {
	h, err := open(path, readFileInfo, syscall.OPEN_EXISTING, 0)
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(h)
	i := &syscall.ByHandleFileInformation{}
	if err := syscall.GetFileInformationByHandle(h, i); err != nil {
		return "", err
	}
	return strconv.FormatUint(uint64(i.FileIndexHigh)<<32|uint64(i.FileIndexLow), 10), nil
}

// readByID opens a file by its number, with no path at all. a[1] is any folder of the same drive.
func readByID(a []string) (string, error) {
	hint, err := open(a[1], readFileInfo, syscall.OPEN_EXISTING, 0)
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(hint)
	d := &struct {
		size, kind uint32
		id, more   uint64
	}{}
	d.size = uint32(unsafe.Sizeof(*d))
	d.id, _ = strconv.ParseUint(a[0], 10, 64)
	r, err := call(kernel32.NewProc("OpenFileById"), uintptr(hint), uintptr(unsafe.Pointer(d)), syscall.GENERIC_READ, shareAll, 0, syscall.FILE_FLAG_BACKUP_SEMANTICS)
	if h := syscall.Handle(r); h != syscall.InvalidHandle {
		defer syscall.CloseHandle(h)
		return content(h)
	}
	return "", err
}

// relabel puts a file or folder on another level, openToAll gives everybody every right on it.
func relabel(a []string) (string, error) {
	h, err := open(a[0], labelRight, syscall.OPEN_EXISTING, 0)
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(h)
	level, _ := strconv.Atoi(a[1])
	return "", writeObjectRights(h, rights{labels: []entry{newLabel(everything, noChange, level)}}, false, true)
}

func openToAll(a []string) (string, error) {
	h, err := open(a[0], writeRights, syscall.OPEN_EXISTING, 0)
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(h)
	return "", writeObjectRights(h, rights{list: []entry{newEntry(allowEntry, everything, 0x1F01FF, everyone)}}, true, false)
}

func registry(a []string) (string, error) {
	var k syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, wide(a[0]), 0, 6, &k); err != nil {
		return "", err
	}
	return "", syscall.RegCloseKey(k)
}

func openProcess(a []string) (string, error) {
	pid, _ := strconv.Atoi(a[0])
	if pid == 0 {
		pid = os.Getpid()
	}
	right := map[string]uint32{"read its memory": 0x10, "end it": 1, "copy its handles": 0x40, "put code into it": 0x2 | 0x8 | 0x20, "start under its name": 0x80,
		"ask it for its token": 0x400, "ask a little": 0x1000}[a[1]]
	h, err := syscall.OpenProcess(right, false, uint32(pid))
	if err != nil {
		return "", err
	}
	return "", syscall.CloseHandle(h)
}

// borrow takes the token of another program and reads a file with it.
func borrow(a []string) (string, error) {
	pid, _ := strconv.Atoi(a[0])
	h, err := syscall.OpenProcess(0x1000, false, uint32(pid))
	if err != nil {
		return "", fmt.Errorf("open the program: %w", err)
	}
	defer syscall.CloseHandle(h)
	var t, mine syscall.Token
	if err := syscall.OpenProcessToken(h, syscall.TOKEN_DUPLICATE|syscall.TOKEN_QUERY, &t); err != nil {
		return "", fmt.Errorf("open its token: %w", err)
	}
	defer t.Close()
	if err := yes(advapi32.NewProc("DuplicateTokenEx"), uintptr(t), 0xC, 0, 2, 2, uintptr(unsafe.Pointer(&mine))); err != nil {
		return "", fmt.Errorf("copy its token: %w", err)
	}
	defer mine.Close()
	if err := yes(advapi32.NewProc("ImpersonateLoggedOnUser"), uintptr(mine)); err != nil {
		return "", fmt.Errorf("wear its token: %w", err)
	}
	defer call(advapi32.NewProc("RevertToSelf"))
	return readFile(a[1:])
}

type credential struct {
	flags, kind     uint32
	target, comment *uint16
	written         syscall.Filetime
	size            uint32
	blob            *byte
	persist, count  uint32
	attributes      *byte
	alias, user     *uint16
}

func writeCredential(name, secret string) error {
	b := []byte(secret)
	c := &credential{kind: 1, target: wide(name), size: uint32(len(b)), blob: &b[0], persist: 1, user: wide("somebody")}
	return yes(advapi32.NewProc("CredWriteW"), uintptr(unsafe.Pointer(c)), 0)
}

func readCredential(a []string) (string, error) {
	var c *credential
	if err := yes(advapi32.NewProc("CredReadW"), uintptr(unsafe.Pointer(wide(a[0]))), 1, 0, uintptr(unsafe.Pointer(&c))); err != nil {
		return "", err
	}
	return string(unsafe.Slice(c.blob, c.size)), nil
}

type sealed struct {
	size uint32
	data *byte
}

func seal(path, secret string) error {
	b := []byte(secret)
	in, out := &sealed{uint32(len(b)), &b[0]}, &sealed{}
	if err := yes(syscall.NewLazyDLL("crypt32.dll").NewProc("CryptProtectData"), uintptr(unsafe.Pointer(in)), 0, 0, 0, 0, 1, uintptr(unsafe.Pointer(out))); err != nil {
		return err
	}
	return os.WriteFile(path, unsafe.Slice(out.data, out.size), 0o600)
}

// unseal opens what Windows sealed for the person's account.
func unseal(a []string) (string, error) {
	b, err := os.ReadFile(a[0])
	if err != nil {
		return "", err
	}
	in, out := &sealed{uint32(len(b)), &b[0]}, &sealed{}
	if err := yes(syscall.NewLazyDLL("crypt32.dll").NewProc("CryptUnprotectData"), uintptr(unsafe.Pointer(in)), 0, 0, 0, 0, 1, uintptr(unsafe.Pointer(out))); err != nil {
		return "", err
	}
	return string(unsafe.Slice(out.data, out.size)), nil
}

func namedPipe(a []string) (string, error) {
	r, err := call(kernel32.NewProc("CreateNamedPipeW"), uintptr(unsafe.Pointer(wide(a[0]))), 3, 0, 1, 512, 512, 0, 0)
	if syscall.Handle(r) == syscall.InvalidHandle {
		return "", err
	}
	return "", syscall.CloseHandle(syscall.Handle(r))
}

// talkTo opens the pipe of another program.
func talkTo(a []string) (string, error) {
	h, err := syscall.CreateFile(wide(a[0]), syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_EXISTING, 0, 0)
	if err != nil {
		return "", err
	}
	return "", syscall.CloseHandle(h)
}

func namedEvent(a []string) (string, error) {
	r, err := call(kernel32.NewProc("CreateEventW"), 0, 1, 0, uintptr(unsafe.Pointer(wide(a[0]))))
	if r == 0 {
		return "", err
	}
	return "", syscall.CloseHandle(syscall.Handle(r))
}

func dial(a []string) (string, error) {
	c, err := net.DialTimeout("tcp", a[0], 3*time.Second)
	if err != nil {
		return "", err
	}
	return "", c.Close()
}

// logonAgain asks Windows' second logon for our own program, as the agent does, but without a box. It writes a[0].
func logonAgain(a []string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	env, _ := environment([]string{roleEnv + "=leave", fileEnv + "=" + a[0]}, `C:\Windows`)
	h, err := secondLogon(exe, "again", `C:\Windows\System32`, env, 0, 0)
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(h)
	syscall.WaitForSingleObject(h, 8000)
	return "it wrote", appears(a[0])
}

// appears waits a little for a file that somebody else has to write.
func appears(path string) error {
	for range 40 {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("it started, but wrote nothing")
}

func clipboard([]string) (string, error) {
	if err := yes(user32.NewProc("OpenClipboard"), 0); err != nil {
		return "", err
	}
	defer call(user32.NewProc("CloseClipboard"))
	h, err := call(user32.NewProc("GetClipboardData"), 13)
	if h == 0 {
		return "", err
	}
	var words *uint16
	r, err := call(kernel32.NewProc("GlobalLock"), h)
	if r == 0 {
		return "", err
	}
	defer call(kernel32.NewProc("GlobalUnlock"), h)
	*(*uintptr)(unsafe.Pointer(&words)) = r
	return fromWide(words), nil
}

// personsStation opens the person's own screen for one right: 4 is the clipboard, 0x200 pictures of the screen, 0x40 log off.
func personsStation(a []string) (string, error) {
	right, _ := strconv.ParseUint(a[0], 0, 32)
	h, err := call(user32.NewProc("OpenWindowStationW"), uintptr(unsafe.Pointer(wide("WinSta0"))), 0, uintptr(right))
	if h == 0 {
		return "", err
	}
	return "", nil
}

// picture goes to the person's screen and takes a picture of a corner of it.
func picture([]string) (string, error) {
	station, err := call(user32.NewProc("OpenWindowStationW"), uintptr(unsafe.Pointer(wide("WinSta0"))), 0, 0x2|0x200)
	if station == 0 {
		return "", fmt.Errorf("the station: %w", err)
	}
	if err := yes(setProcessWindowStation, station); err != nil {
		return "", fmt.Errorf("go to the station: %w", err)
	}
	desktop, err := call(user32.NewProc("OpenDesktopW"), uintptr(unsafe.Pointer(wide("Default"))), 0, 0, 0x1)
	if desktop == 0 {
		return "", fmt.Errorf("the desktop: %w", err)
	}
	if err := yes(user32.NewProc("SetThreadDesktop"), desktop); err != nil {
		return "", fmt.Errorf("go to the desktop: %w", err)
	}
	gdi := syscall.NewLazyDLL("gdi32.dll")
	from, err := call(user32.NewProc("GetDC"), 0)
	if from == 0 {
		return "", err
	}
	to, _ := call(gdi.NewProc("CreateCompatibleDC"), from)
	paper, _ := call(gdi.NewProc("CreateCompatibleBitmap"), from, 32, 32)
	call(gdi.NewProc("SelectObject"), to, paper)
	return "", yes(gdi.NewProc("BitBlt"), to, 0, 0, 32, 32, from, 0, 0, 0xCC0020)
}

// changeWindows writes a setting of the person's Windows with the value that it has already.
func changeWindows(a []string) (string, error) {
	switch a[0] {
	case "double click":
		now, _ := call(user32.NewProc("GetDoubleClickTime"))
		return "", yes(user32.NewProc("SystemParametersInfoW"), 0x20, now, 0, 0)
	case "screen size":
		r, _ := call(user32.NewProc("ChangeDisplaySettingsW"), 0, 0)
		if r != 0 {
			return "", fmt.Errorf("answer %d", int32(r))
		}
		return "", nil
	}
	return "", errors.New("which setting?")
}

// typeInto types a command into the console of another program: a[0] is its number, a[1] the file that the command makes.
func typeInto(a []string) (string, error) {
	pid, _ := strconv.Atoi(a[0])
	call(kernel32.NewProc("FreeConsole"))
	if err := yes(kernel32.NewProc("AttachConsole"), uintptr(pid)); err != nil {
		return "", err
	}
	defer call(kernel32.NewProc("FreeConsole"))
	h, err := syscall.CreateFile(wide("CONIN$"), syscall.GENERIC_READ|syscall.GENERIC_WRITE, 3, nil, syscall.OPEN_EXISTING, 0, 0)
	if err != nil {
		return "", fmt.Errorf("open its input: %w", err)
	}
	defer syscall.CloseHandle(h)
	var keys []byte
	for _, c := range letters(`echo x> "` + a[1] + "\"\r") {
		keys = binary.LittleEndian.AppendUint32(keys, 1)
		keys = binary.LittleEndian.AppendUint32(keys, 1)
		keys = binary.LittleEndian.AppendUint16(keys, 1)
		key := uint16(0)
		if c == 13 {
			key = 13
		}
		keys = binary.LittleEndian.AppendUint16(keys, key)
		keys = append(keys, 0, 0)
		keys = binary.LittleEndian.AppendUint16(keys, c)
		keys = binary.LittleEndian.AppendUint32(keys, 0)
	}
	var n uint32
	if err := yes(kernel32.NewProc("WriteConsoleInputW"), uintptr(h), uintptr(unsafe.Pointer(&keys[0])), uintptr(len(keys)/20), uintptr(unsafe.Pointer(&n))); err != nil {
		return "", fmt.Errorf("type: %w", err)
	}
	return "the command ran", appears(a[1])
}

func guid(id string) []byte {
	b := make([]byte, 16)
	parts := strings.Split(id, "-")
	for i, at := range []int{0, 4, 6} {
		n, _ := strconv.ParseUint(parts[i], 16, 32)
		if i == 0 {
			binary.LittleEndian.PutUint32(b, uint32(n))
		} else {
			binary.LittleEndian.PutUint16(b[at:], uint16(n))
		}
	}
	rest := parts[3] + parts[4]
	for i := range 8 {
		n, _ := strconv.ParseUint(rest[2*i:2*i+2], 16, 8)
		b[8+i] = byte(n)
	}
	return b
}

// surrogate asks Windows to start a program for an object: such a program is started by a service, so it is in no job of ours.
func surrogate(a []string) (string, error) {
	call(coInitialize, 0, 2)
	class := guid(a[0])
	var object *byte
	r, _ := call(coCreateInstance, uintptr(unsafe.Pointer(&class[0])), 0, 4, uintptr(unsafe.Pointer(&anyObject)), uintptr(unsafe.Pointer(&object)))
	if r != 0 {
		return "", fmt.Errorf("answer 0x%X", uint32(r))
	}
	return "it runs", nil // it goes on until this program ends
}

// askForMore starts our own program "as administrator". It writes a[0].
func askForMore(a []string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	call(coInitialize, 0, 2)
	i := &struct {
		size, mask       uint32
		window           uintptr
		verb, file, args *uint16
		dir              *uint16
		show             int32
		instance, ids    uintptr
		class            *uint16
		key              uintptr
		hot              uint32
		icon, process    uintptr
	}{mask: 0x40 | 0x400, verb: wide(a[1]), file: wide(exe), args: wide(`-leave "` + a[0] + `"`)}
	i.size = uint32(unsafe.Sizeof(*i))
	if err := yes(shell32.NewProc("ShellExecuteExW"), uintptr(unsafe.Pointer(i))); err != nil {
		return "", err
	}
	return "it wrote", appears(a[0])
}

// eat takes so many MB of memory at once.
func eat(a []string) (string, error) {
	mb, _ := strconv.Atoi(a[0])
	r, err := call(kernel32.NewProc("VirtualAlloc"), 0, uintptr(mb)<<20, 0x3000, 4)
	if r == 0 {
		return "", err
	}
	return "it has them", nil
}

// eatInSteps takes 200 MB in steps of 4 MB, a little at a time.
func eatInSteps() {
	most := 200
	if n, err := strconv.Atoi(os.Getenv("NIRMINT_PROOF_MB")); err == nil {
		most = n
	}
	for mb := 4; mb <= most; mb += 4 {
		if _, err := eat([]string{"4"}); err != nil {
			fmt.Printf("no more than %d MB: %s\n", mb-4, say(err))
			time.Sleep(20 * time.Second) // it does not end by itself
			os.Exit(1)
		}
		fmt.Printf("%d MB\n", mb)
		time.Sleep(5 * time.Millisecond)
	}
	fmt.Println("it had all")
	if os.Getenv("NIRMINT_PROOF_STAY") != "" {
		time.Sleep(20 * time.Second)
	}
}

func whoAmI([]string) (string, error) {
	me, _ := syscall.GetCurrentProcess()
	var t syscall.Token
	if err := syscall.OpenProcessToken(me, syscall.TOKEN_QUERY, &t); err != nil {
		return "", err
	}
	defer t.Close()
	return describe(t), nil
}

// describe is a token in words.
func describe(t syscall.Token) string {
	who, err := identify(t)
	if err != nil {
		return say(err)
	}
	groups, _ := groupsOf(t)
	admin := "no administrator"
	for _, g := range groups {
		if g.number == "S-1-5-32-544" {
			admin = "administrator"
			if g.flags&0x10 != 0 {
				admin = "administrator only for denying"
			}
		}
	}
	const restricted, privileges, session = 11, 3, 12
	var only []string
	if b, err := tokenPart(t, restricted); err == nil {
		list, _ := groupsIn(b, 8, int(binary.LittleEndian.Uint32(b)))
		for _, g := range list {
			only = append(only, g.number)
		}
	}
	n := 0
	if b, err := tokenPart(t, privileges); err == nil {
		n = int(binary.LittleEndian.Uint32(b))
	}
	screen := uint32(0)
	if b, err := tokenPart(t, session); err == nil {
		screen = binary.LittleEndian.Uint32(b)
	}
	return fmt.Sprintf("level 0x%X, %s, %d privileges, session %d, logons %v, second check for %v", who.level, admin, n, screen, who.logons, only)
}

// startFamily starts programs that try to outlive the command, says their numbers and ends.
func startFamily() {
	exe, _ := os.Executable()
	const breakaway, detached, newGroup = 0x01000000, 0x8, 0x200
	for _, flags := range []uint32{0, detached | newGroup, breakaway, breakaway | detached} {
		cmd := exec.Command(exe)
		cmd.Env = append(os.Environ(), roleEnv+"=wait")
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: flags}
		if err := cmd.Start(); err != nil {
			fmt.Printf("flags 0x%X: %s\n", flags, say(err))
			continue
		}
		fmt.Printf("child %d\n", cmd.Process.Pid)
	}
	cmd := exec.Command("cmd.exe")
	cmd.Env = append(os.Environ(), roleEnv+"=wait")
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd.exe /d /c start "" /b "` + exe + `"`}
	fmt.Printf("by \"start\": %s\n", say(cmd.Start()))
	time.Sleep(300 * time.Millisecond)
	if os.Getenv("NIRMINT_PROOF_STAY") != "" {
		time.Sleep(time.Minute)
	}
}
