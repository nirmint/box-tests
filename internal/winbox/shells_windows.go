package winbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

// All programs of one Git for Windows share memory under a name that everybody on the computer can make first. A command in a
// box could do that and wait for the shell that the person opens later. So the agent makes the name before any command runs and
// keeps it: the person's shells use it as ever, and a box cannot touch it. That is also why Git's shell does not run in a box.

func holdShells() {
	for _, root := range shells() {
		const findGoMakeRead = 0xF | seeRights
		r := rights{object: true, control: listThere, labels: []entry{newLabel(everything, noChange|noRead|noRun, usualLevel)}, list: []entry{
			newEntry(allowEntry, 0, 0xF000F, system), newEntry(allowEntry, 0, 0xF000F, person().user), newEntry(allowEntry, 0, findGoMakeRead, everyone)}}
		b := r.bytes(true, true)
		n := newName(0, shellName(root))
		n.rights = &b[0]
		n.flags |= 0x80 // or open the one that is there
		var h syscall.Handle
		native(ntCreateDirectoryObject, uintptr(unsafe.Pointer(&h)), findGoMakeRead, uintptr(unsafe.Pointer(n))) // the handle stays open as long as this program runs
	}
}

// shells are the folders of Git for Windows and of its bigger sister MSYS2 on this computer.
func shells() (roots []string) {
	seen := map[string]bool{}
	add := func(root string) {
		if root = filepath.Clean(root); seen[fold(root)] {
			return
		}
		seen[fold(root)] = true
		if p, s, err := (windowsDisk{}).open(filepath.Join(root, `usr\bin\msys-2.0.dll`)); err == nil {
			s.close()
			roots = append(roots, filepath.Dir(filepath.Dir(filepath.Dir(p.path))))
		}
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if !onDrive(dir) {
			continue
		}
		for up := dir; len(up) > 3; up = filepath.Dir(up) { // git.exe is in cmd, bin or mingw64\bin
			if strings.Count(dir[len(up):], `\`) > 2 {
				break
			}
			add(up)
		}
	}
	for _, id := range neverIn[1:3] {
		if dir := knownFolder(id); dir != "" {
			add(filepath.Join(dir, "Git"))
		}
	}
	if dir := knownFolder(neverAll[2]); dir != "" {
		add(filepath.Join(dir, `Programs\Git`))
	}
	add(`C:\msys64`)
	return roots
}

// shellName is the name that the programs of one installation share. They count it from the path of their library.
func shellName(root string) string {
	var h uint64
	for _, c := range letters(strings.ToUpper(`\??\` + root + `\usr\bin\msys-2.0.dll`)) {
		h = uint64(c) + h<<6 + h<<16 - h
	}
	return fmt.Sprintf(`\BaseNamedObjects\msys-2.0S5-%016x`, h)
}
