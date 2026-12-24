package winbox

import (
	"slices"
	"strings"
	"syscall"
	"unsafe"
)

// A command can ask a service of Windows for an object, and Windows then starts a program for it: not in our jobs, but with the
// command's own logon. So when a command has ended, everything with this logon ends too.

// endLogon ends all programs of one logon session of ours. It never ends one of the person's.
func endLogon(number string) {
	const logons = "S-1-5-5-"
	if !strings.HasPrefix(number, logons) || slices.Contains(person().logons, number) {
		return
	}
	for range 5 { // one that ends may have started another one just before
		left := false
		for _, pid := range allPrograms() {
			left = endOne(pid, number) || left
		}
		if !left {
			return
		}
	}
}

// endOne ends a program if it belongs to this logon, and says whether it did.
func endOne(pid uint32, number string) bool {
	const ask = 0x1000
	h, err := syscall.OpenProcess(ask|syscall.PROCESS_TERMINATE|syscall.SYNCHRONIZE, false, pid)
	if err != nil {
		return false // of another person or of Windows, or it is gone
	}
	defer syscall.CloseHandle(h)
	var t syscall.Token
	if syscall.OpenProcessToken(h, syscall.TOKEN_QUERY, &t) != nil {
		return false
	}
	groups, err := groupsOf(t)
	t.Close()
	if err != nil || !slices.ContainsFunc(groups, func(g group) bool { return g.number == number && g.flags&groupIsOf == groupIsOf }) {
		return false
	}
	if syscall.TerminateProcess(h, 1) != nil {
		return false
	}
	syscall.WaitForSingleObject(h, 1000)
	return true
}

// allPrograms are the numbers of all programs that run.
func allPrograms() (pids []uint32) {
	h, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer syscall.CloseHandle(h)
	e := syscall.ProcessEntry32{}
	e.Size = uint32(unsafe.Sizeof(e))
	for err = syscall.Process32First(h, &e); err == nil; err = syscall.Process32Next(h, &e) {
		pids = append(pids, e.ProcessID)
	}
	return pids
}
