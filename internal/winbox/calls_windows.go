package winbox

import (
	"errors"
	"syscall"
	"unsafe"
)

// The functions of Windows that Go's own library does not offer, called as Microsoft's documentation says.
var (
	advapi32 = syscall.NewLazyDLL("advapi32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	ntdll    = syscall.NewLazyDLL("ntdll.dll")
	ole32    = syscall.NewLazyDLL("ole32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	user32   = syscall.NewLazyDLL("user32.dll")

	createProcessWithLogon   = advapi32.NewProc("CreateProcessWithLogonW")
	createRestrictedToken    = advapi32.NewProc("CreateRestrictedToken")
	getKernelObjectSecurity  = advapi32.NewProc("GetKernelObjectSecurity")
	setKernelObjectSecurity  = advapi32.NewProc("SetKernelObjectSecurity")
	setTokenInformation      = advapi32.NewProc("SetTokenInformation")
	assignProcessToJob       = kernel32.NewProc("AssignProcessToJobObject")
	createJobObject          = kernel32.NewProc("CreateJobObjectW")
	getFileInformationEx     = kernel32.NewProc("GetFileInformationByHandleEx")
	getFinalPathName         = kernel32.NewProc("GetFinalPathNameByHandleW")
	getQueuedMessage         = kernel32.NewProc("GetQueuedCompletionStatus")
	getVolumeInformation     = kernel32.NewProc("GetVolumeInformationByHandleW")
	initializeAttributes     = kernel32.NewProc("InitializeProcThreadAttributeList")
	postQueuedMessage        = kernel32.NewProc("PostQueuedCompletionStatus")
	queryJobObject           = kernel32.NewProc("QueryInformationJobObject")
	setErrorMode             = kernel32.NewProc("SetErrorMode")
	setJobObject             = kernel32.NewProc("SetInformationJobObject")
	terminateJobObject       = kernel32.NewProc("TerminateJobObject")
	updateAttribute          = kernel32.NewProc("UpdateProcThreadAttribute")
	ntCreateDirectoryObject  = ntdll.NewProc("NtCreateDirectoryObject")
	ntOpenFile               = ntdll.NewProc("NtOpenFile")
	statusToError            = ntdll.NewProc("RtlNtStatusToDosError")
	coCreateInstance         = ole32.NewProc("CoCreateInstance")
	coInitialize             = ole32.NewProc("CoInitializeEx")
	coTaskMemFree            = ole32.NewProc("CoTaskMemFree")
	getKnownFolderPath       = shell32.NewProc("SHGetKnownFolderPath")
	createDesktop            = user32.NewProc("CreateDesktopW")
	createWindowStation      = user32.NewProc("CreateWindowStationW")
	getProcessWindowStation  = user32.NewProc("GetProcessWindowStation")
	getUserObjectInformation = user32.NewProc("GetUserObjectInformationW")
	setProcessWindowStation  = user32.NewProc("SetProcessWindowStation")
)

// call calls a function. A pointer has to become a number in the list of arguments itself: only then Go leaves what it points
// to in its place until the function is back.
//
//go:uintptrescapes
func call(p *syscall.LazyProc, args ...uintptr) (uintptr, error) {
	if err := p.Find(); err != nil {
		return 0, err
	}
	r, _, err := p.Call(args...)
	if err == nil || err == syscall.Errno(0) {
		err = errors.New(p.Name + " did not say why")
	}
	return r, err
}

// yes calls a function that answers with yes or no.
//
//go:uintptrescapes
func yes(p *syscall.LazyProc, args ...uintptr) error {
	if r, err := call(p, args...); r == 0 {
		return err
	}
	return nil
}

// native calls a function of Windows' lower half, which answers with a status.
//
//go:uintptrescapes
func native(p *syscall.LazyProc, args ...uintptr) error {
	if err := p.Find(); err != nil {
		return err
	}
	r, _, _ := p.Call(args...)
	switch status := uint32(r); {
	case int32(status) >= 0:
		return nil
	case status == 0xC0000056: // it is being deleted, only somebody still has it open
		return syscall.ERROR_FILE_NOT_FOUND
	default:
		n, _, _ := statusToError.Call(uintptr(status))
		return syscall.Errno(n)
	}
}

// Numbers of errors that need an answer of their own.
const (
	errShared    syscall.Errno = 32  // another program has the file open
	errLocked    syscall.Errno = 33  // another program holds a part of it
	errVirus     syscall.Errno = 225 // the antivirus says no
	errVirusGone syscall.Errno = 226 // and has deleted it
	errAdmin     syscall.Errno = 740 // the program wants administrator rights
	errNoMemory  syscall.Errno = 1455
)

// wide is a text for Windows. Paths with a zero character were refused before.
func wide(s string) *uint16 { return &append(letters(s), 0)[0] }

func text(b []uint16) string { return syscall.UTF16ToString(b) }

// Things of Windows that carry rights: files, programs, tokens, screens. All of them take and give rights in the same form.

const (
	listPart  = 4 // the list of rights
	labelPart = 0x10
)

func readObjectRights(h syscall.Handle) (rights, error) {
	b := make([]byte, 1024)
	for {
		var n uint32
		err := yes(getKernelObjectSecurity, uintptr(h), listPart|labelPart, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), uintptr(unsafe.Pointer(&n)))
		if err == nil {
			return readRights(b[:n])
		} else if err != syscall.ERROR_INSUFFICIENT_BUFFER || int(n) <= len(b) {
			return rights{}, err
		}
		b = make([]byte, n)
	}
}

// writeObjectRights is a variable because Wine, where the tests rehearse, knows no labels.
var writeObjectRights = func(h syscall.Handle, r rights, list, label bool) error {
	b, what := r.bytes(list, label), uintptr(0)
	if list {
		what |= listPart
	}
	if label {
		what |= labelPart
	}
	return yes(setKernelObjectSecurity, uintptr(h), what, uintptr(unsafe.Pointer(&b[0])))
}

// security goes to the functions that make something new.
type security struct {
	size    uint32
	rights  *byte
	inherit int32
}

func newSecurity(r rights) *security {
	b := r.bytes(true, len(r.labels) > 0)
	s := &security{rights: &b[0]}
	s.size = uint32(unsafe.Sizeof(*s))
	return s
}

// Names of the lower half.

type nativeText struct {
	size, room uint16
	text       *uint16
}

type nativeName struct {
	size    uint32
	folder  syscall.Handle
	name    *nativeText
	flags   uint32
	rights  *byte
	quality unsafe.Pointer
}

func newName(folder syscall.Handle, name string) *nativeName {
	u := append(letters(name), 0)
	n := &nativeName{folder: folder, name: &nativeText{uint16(2*len(u) - 2), uint16(2 * len(u)), &u[0]}, flags: 0x40} // upper and lower case are the same
	n.size = uint32(unsafe.Sizeof(*n))
	return n
}
