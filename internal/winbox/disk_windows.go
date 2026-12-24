package winbox

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"nirmint/internal/phonetext"
)

// windowsDisk is the disk of keeper on a real drive. A folder on the list is opened by its path; everything inside is opened
// from the open folder it lies in, and a link is opened itself, never what it leads to.
type windowsDisk struct{}

const (
	readFileData = 0x1 // for a folder: list it
	makeInFolder = 0x2
	goThrough    = 0x20
	readFileInfo = 0x80
	writeRights  = 0x40000 // change the list of rights
	whileWaiting = 0x100000
	shareAll     = 7

	optionWait, optionBackup, optionLink = 0x20, 0x4000, 0x200000
)

func (windowsDisk) open(path string) (place, spot, error) {
	path = plainPath(path)
	if !onDrive(path) {
		return place{}, nil, phonetext.Error(phonetext.WindowsBoxDrive.Text(path))
	}
	h, err := syscall.CreateFile(wide(`\\?\`+path), seeRights|readFileInfo, shareAll, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return place{}, nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	s := &windowsSpot{h: h, may: seeRights | readFileInfo}
	p, err := s.place(path)
	if err != nil {
		s.close()
		return place{}, nil, err
	}
	return p, s, nil
}

// plainPath takes the prefix away that only says "do not look at this path".
func plainPath(path string) string {
	path = filepath.Clean(path)
	if rest, ok := strings.CutPrefix(path, `\\?\`); ok && onDrive(rest) {
		return rest
	}
	return path
}

func onDrive(path string) bool { return len(path) >= 3 && path[1:3] == `:\` }

func (windowsDisk) gone(path string) bool {
	_, err := os.Stat(path)
	_, drive := os.Stat(filepath.VolumeName(path) + `\`)
	return errors.Is(err, fs.ErrNotExist) && drive == nil
}

// windowsSpot is an open file or folder. may says for what it was opened; for more it is opened once again.
type windowsSpot struct {
	h      syscall.Handle
	may    uint32
	listed syscall.Handle // the same folder, opened to list it
}

func (s *windowsSpot) place(asked string) (place, error) {
	var i syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(s.h, &i); err != nil {
		return place{}, fmt.Errorf("%s: %w", asked, err)
	}
	var flags uint32
	if err := yes(getVolumeInformation, uintptr(s.h), 0, 0, 0, 0, uintptr(unsafe.Pointer(&flags)), 0, 0); err != nil {
		return place{}, fmt.Errorf("the drive of %s: %w", asked, err)
	}
	real, err := s.path()
	if err != nil { // never "it is not there": what is not there needs no hiding
		return place{}, fmt.Errorf("where %s is: %v", asked, err)
	}
	const keepsRights = 0x8
	if !onDrive(real) || flags&keepsRights == 0 {
		return place{}, phonetext.Error(phonetext.WindowsBoxDrive.Text(asked))
	}
	id := uint64(i.FileIndexHigh)<<32 | uint64(i.FileIndexLow)
	if onlyThis(id) == 0 { // two such folders would be the same one for a bot
		return place{}, broken(asked, errors.New("its drive has no number for it"))
	}
	return place{asked: longPath(asked), path: real, number: folderNumber(i.VolumeSerialNumber, id), folder: i.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0}, nil
}

// path is where it really is.
func (s *windowsSpot) path() (string, error) {
	b := make([]uint16, 512)
	for {
		n, err := call(getFinalPathName, uintptr(s.h), uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0)
		if n == 0 {
			return "", err
		} else if int(n) < len(b) {
			return strings.TrimPrefix(text(b[:n]), `\\?\`), nil
		}
		b = make([]uint16, n+1)
	}
}

// longPath writes short names like RUNNER~1 out.
func longPath(path string) string {
	b := make([]uint16, 512)
	for {
		n, err := syscall.GetLongPathName(wide(`\\?\`+path), &b[0], uint32(len(b)))
		if err != nil || n == 0 {
			return path
		} else if int(n) < len(b) {
			return strings.TrimPrefix(text(b[:n]), `\\?\`)
		}
		b = make([]uint16, n+1)
	}
}

func (s *windowsSpot) rights() (rights, error) { return readObjectRights(s.h) }

func (s *windowsSpot) change(r rights, list, label bool) error {
	need := uint32(0)
	if list {
		need |= writeRights
	}
	if label {
		need |= labelRight
	}
	if s.may&need == need {
		return writeObjectRights(s.h, r, list, label)
	}
	h, err := s.again(need)
	if label && errors.Is(err, fs.ErrPermission) {
		// On a drive that is not the person's own, such as D:, they own their files but have no right to set a label. The owner
		// may change the list, so the list gives them this right for a moment and is put back at once.
		if h, err = s.again(writeRights); err != nil {
			return err
		}
		lent := r
		lent.list = append([]entry{newEntry(allowEntry, 0, labelRight, person().user)}, r.list...)
		err = writeObjectRights(h, lent, true, false)
		syscall.CloseHandle(h)
		if err != nil {
			return err
		}
		h, err = s.again(writeRights | labelRight)
		list = true
	}
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	return writeObjectRights(h, r, list, label)
}

// again opens the same file or folder for something else.
func (s *windowsSpot) again(rights uint32) (syscall.Handle, error) {
	return openIn(s.h, "", rights|whileWaiting)
}

// openIn opens something in an open folder, or with no name the folder or file itself.
func openIn(folder syscall.Handle, name string, rights uint32) (h syscall.Handle, err error) {
	n := newName(folder, name)
	var status [2]uintptr
	err = native(ntOpenFile, uintptr(unsafe.Pointer(&h)), uintptr(rights), uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(&status)), shareAll, optionWait|optionBackup|optionLink)
	return h, err
}

func (s *windowsSpot) names() int {
	var i syscall.ByHandleFileInformation
	if syscall.GetFileInformationByHandle(s.h, &i) != nil {
		return 2 // unknown: it is treated as if it had another one
	}
	return int(i.NumberOfLinks)
}

func (s *windowsSpot) each(do func(item) error) (err error) {
	if s.listed == 0 {
		if s.listed, err = s.again(readFileData | goThrough | readFileInfo); err != nil {
			return err
		}
	}
	const first, more = 11, 10 // names with their numbers on the drive
	b := make([]uint64, 8<<10)
	for class := uintptr(first); ; class = more {
		err := yes(getFileInformationEx, uintptr(s.listed), class, uintptr(unsafe.Pointer(&b[0])), uintptr(8*len(b)))
		if err == syscall.ERROR_NO_MORE_FILES || class == first && err == syscall.ERROR_FILE_NOT_FOUND { // the second: a drive with nothing on it
			return nil
		} else if err != nil {
			return err
		}
		items, err := readItems(unsafe.Slice((*byte)(unsafe.Pointer(&b[0])), 8*len(b)))
		if err != nil {
			return err
		}
		for _, it := range items {
			if err := do(it); err != nil {
				return err
			}
		}
	}
}

func (s *windowsSpot) open(it item) (spot, error) {
	const see = seeRights | readFileInfo
	h, err := openIn(s.listed, it.name, see|writeRights|labelRight|whileWaiting)
	if err == nil {
		return &windowsSpot{h: h, may: see | writeRights | labelRight}, nil
	}
	if errors.Is(err, fs.ErrPermission) {
		h, err = openIn(s.listed, it.name, see|whileWaiting)
	}
	if err != nil {
		return nil, err
	}
	return &windowsSpot{h: h, may: see}, nil
}

func (s *windowsSpot) shut(it item) bool {
	h, err := openIn(s.listed, it.name, readFileData|whileWaiting)
	if err == nil {
		syscall.CloseHandle(h)
	}
	return errors.Is(err, fs.ErrPermission)
}

func (s *windowsSpot) flush() {
	if h, err := s.again(makeInFolder); err == nil {
		syscall.FlushFileBuffers(h)
		syscall.CloseHandle(h)
	}
}

func (s *windowsSpot) close() {
	syscall.CloseHandle(s.h)
	if s.listed != 0 {
		syscall.CloseHandle(s.listed)
	}
}

// Folders of Windows and of the person that are no work folder. A command that may change them could put a program where the
// person starts it later, outside the box. PowerShell reads a script in the documents at each start.
var (
	neverIn = []string{ // and nothing inside either
		"F38BF404-1D43-42F2-9305-67DE0B28FC23", // Windows
		"905E63B6-C1BF-494E-B29C-65B732D3D21A", // Program Files
		"7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E", // Program Files (x86)
		"B97D20BB-F46A-4C97-BA10-5E3608430854", // Startup
		"82A5EA35-D9CD-47C5-9629-E15D2F714E6E", // Startup for all users
	}
	neverAll = []string{ // a folder inside is fine
		"5E6C858F-0E22-4760-9AFE-EA3317B67173", // the person's folder
		"FDD39AD0-238F-46AF-ADB4-6C85480369C7", // Documents
		"F1B32785-6FBA-4FCF-9D55-7B8E7F157091", // AppData\Local
		"3EB685DB-65F9-4CF6-A03A-E3EF65729F3D", // AppData\Roaming
		"62AB5D82-FDC1-4DC3-A9DD-070D1D495D97", // ProgramData
	}
)

type systemFolders struct{ in, all []string }

var findSystemFolders = sync.OnceValue(func() (found systemFolders) {
	real := func(path string) string {
		if p, s, err := (windowsDisk{}).open(path); err == nil {
			s.close()
			return p.path
		}
		return path
	}
	for _, id := range neverIn {
		if path := knownFolder(id); path != "" {
			found.in = append(found.in, real(path))
		}
	}
	for _, id := range neverAll {
		if path := knownFolder(id); path != "" {
			found.all = append(found.all, real(path))
		}
	}
	if own, err := os.Executable(); err == nil { // a command that could change this program would be out at its next start
		found.all = append(found.all, real(own))
	}
	return found
})

func isSystemFolder(path string) bool {
	if above(path) == "" {
		return true // a whole drive
	}
	f := findSystemFolders()
	for _, p := range f.in {
		if same(path, p) || inside(path, p) || inside(p, path) {
			return true
		}
	}
	for _, p := range f.all {
		if same(path, p) || inside(p, path) {
			return true
		}
	}
	return false
}

// knownFolder asks Windows where one of its folders is, "" when there is none.
func knownFolder(id string) string {
	var b [16]byte
	for i, part := range strings.Split(id, "-") {
		for k := 0; k < len(part); k += 2 {
			var n byte
			fmt.Sscanf(part[k:k+2], "%02X", &n)
			at := map[int]int{0: 0, 1: 4, 2: 6, 3: 8, 4: 10}[i]
			if i < 3 { // the first three are numbers, the lowest byte first
				b[at+len(part)/2-1-k/2] = n
			} else {
				b[at+k/2] = n
			}
		}
	}
	var path *uint16
	r, _ := call(getKnownFolderPath, uintptr(unsafe.Pointer(&b[0])), 0, 0, uintptr(unsafe.Pointer(&path)))
	if path == nil {
		return ""
	}
	defer call(coTaskMemFree, uintptr(unsafe.Pointer(path)))
	if r != 0 {
		return ""
	}
	return fromWide(path)
}

// fromWide is a text that Windows keeps in its own memory.
func fromWide(p *uint16) string {
	n := 0
	for *(*uint16)(unsafe.Add(unsafe.Pointer(p), 2*n)) != 0 {
		n++
	}
	return text(unsafe.Slice(p, n))
}
