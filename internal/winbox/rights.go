package winbox

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// The list of rights and the label that Windows keeps for every file and folder, as bytes. The layout is Microsoft's public one
// ([MS-DTYP] 2.4.2 to 2.4.6). Nothing here asks the system, so all of it is tested everywhere.

// Numbers of our own. Windows leaves everything that begins with S-1-9 to programs. None of ours is an account: nobody can log on
// as one, so a right that is given to it gives nothing to another person or to a program outside a box.
const (
	family   = "S-1-9-1518267"
	works    = family + "-1-" // + the folder: the commands that may change this folder carry the number
	finished = family + "-2"  // stands in the list of a work folder itself once everything in it has its rights
)

// folderNumber is the number of one work folder. It is made from the folder itself (its drive, and its number on that drive), so
// a copy of the folder that took the rights along is not open to the commands of the first one.
func folderNumber(drive uint32, file uint64) string {
	return fmt.Sprintf("%s%d-%d-%d", works, drive, uint32(file>>32), uint32(file))
}

// Levels: a program cannot change what lies above its own level, and cannot read there where the label says so.
const (
	boxLevel   = 0x1F00 // our own, just under the usual one
	usualLevel = 0x2000 // of the person's programs, and of every file without a label
)

const (
	allowEntry, denyEntry, labelEntry = 0x00, 0x01, 0x11 // kinds of an entry

	// Flags of an entry.
	toFiles    = 0x01 // files that are made inside get it too
	toFolders  = 0x02
	notHere    = 0x08 // it is only for what is made inside
	fromAbove  = 0x10 // it came from the folder above, nobody gave it here
	everything = toFiles | toFolders

	// What a label forbids to lower levels.
	noChange, noRead, noRun = 1, 2, 4

	// Rights.
	changeRight = 0x1301BF // read, write, run and delete, but not change the rights
	deleteIn    = 0x40     // on a folder: delete what lies in it, also what has no right of its own
	seeRights   = 0x20000
	labelRight  = 0x80000 // take over; Windows asks for it when a label is set

	// Parts of the control number.
	listThere, listFromAbove, listAlone = 0x4, 0x400, 0x1000 // alone: what the folder above hands down does not reach it
	labelThere                          = 0x10
)

// entry is one line of a list. raw is all of it, as Windows wrote it: lines that this program does not know stay as they are.
type entry struct {
	kind, flags byte
	mask        uint32
	who         string
	raw         []byte
}

func newEntry(kind, flags byte, mask uint32, who string) entry {
	s := numberBytes(who)
	b := []byte{kind, flags}
	b = binary.LittleEndian.AppendUint16(b, uint16(8+len(s)))
	b = binary.LittleEndian.AppendUint32(b, mask)
	return entry{kind, flags, mask, who, append(b, s...)}
}

func newLabel(flags byte, forbids uint32, level int) entry {
	return newEntry(labelEntry, flags, forbids, levelNumber(level))
}

func levelNumber(level int) string { return "S-1-16-" + strconv.Itoa(level) }

// level of a label.
func (e entry) level() int {
	n, _ := strconv.Atoi(strings.TrimPrefix(e.who, "S-1-16-"))
	return n
}

func (e entry) with(flags byte) entry { return newEntry(e.kind, flags, e.mask, e.who) }

// numberBytes is a number like S-1-5-18 as Windows keeps it. Only numbers from this program come here.
func numberBytes(text string) []byte {
	parts := strings.Split(text, "-")
	n := make([]uint64, len(parts))
	for i, p := range parts[1:] {
		v, err := strconv.ParseUint(p, 10, 48)
		if err != nil {
			panic("winbox: not a number of an account: " + text)
		}
		n[i+1] = v
	}
	b := []byte{byte(n[1]), byte(len(n) - 3)}
	b = append(b, binary.BigEndian.AppendUint64(nil, n[2])[2:]...)
	for _, v := range n[3:] {
		b = binary.LittleEndian.AppendUint32(b, uint32(v))
	}
	return b
}

func numberText(b []byte) (string, bool) {
	if len(b) < 8 || len(b) < 8+4*int(b[1]) {
		return "", false
	}
	s := fmt.Sprintf("S-%d-%d", b[0], binary.BigEndian.Uint64(append([]byte{0, 0}, b[2:8]...)))
	for i := range int(b[1]) {
		s += "-" + strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b[8+4*i:])), 10)
	}
	return s, true
}

var errRights = errors.New("the list of rights is damaged")

// readList takes a list apart. Every length is checked: a damaged list is an error, never a short list.
func readList(b []byte) (form byte, list []entry, err error) {
	if len(b) < 8 || int(binary.LittleEndian.Uint16(b[2:])) > len(b) || binary.LittleEndian.Uint16(b[2:]) < 8 {
		return 0, nil, errRights
	}
	form, b = b[0], b[:binary.LittleEndian.Uint16(b[2:])]
	n := binary.LittleEndian.Uint16(b[4:])
	b = b[8:]
	for ; n > 0; n-- {
		if len(b) < 4 {
			return 0, nil, errRights
		}
		size := int(binary.LittleEndian.Uint16(b[2:]))
		if size < 4 || size > len(b) {
			return 0, nil, errRights
		}
		e := entry{kind: b[0], flags: b[1], raw: bytes.Clone(b[:size])}
		if e.kind == allowEntry || e.kind == denyEntry || e.kind == labelEntry {
			if size < 8 {
				return 0, nil, errRights
			}
			var ok bool
			e.mask = binary.LittleEndian.Uint32(b[4:])
			if e.who, ok = numberText(b[8:size]); !ok {
				return 0, nil, errRights
			}
		}
		list, b = append(list, e), b[size:]
	}
	return form, list, nil
}

func listBytes(form byte, list []entry) []byte {
	size := 8
	for _, e := range list {
		size += len(e.raw)
	}
	b := binary.LittleEndian.AppendUint16([]byte{max(form, 2), 0}, uint16(size))
	b = append(binary.LittleEndian.AppendUint16(b, uint16(len(list))), 0, 0)
	for _, e := range list {
		b = append(b, e.raw...)
	}
	return b
}

// rights are the list and the labels of one file or folder.
type rights struct {
	object  bool // they are of a program or a screen: nothing comes from above there
	control uint16
	form    byte
	list    []entry
	noList  bool // there is none at all: everybody may do everything
	labels  []entry
}

// readRights reads the form in which Windows hands rights out.
func readRights(b []byte) (r rights, err error) {
	if len(b) < 20 {
		return r, errRights
	}
	r.control = binary.LittleEndian.Uint16(b[2:])
	part := func(at int) ([]byte, bool, error) {
		n := int(binary.LittleEndian.Uint32(b[at:]))
		if n > len(b) {
			return nil, false, errRights
		}
		return b[n:], n != 0, nil
	}
	list, there, err := part(16)
	if err != nil {
		return r, err
	}
	if r.noList = !there || r.control&listThere == 0; !r.noList {
		if r.form, r.list, err = readList(list); err != nil {
			return r, err
		}
	}
	marks, there, err := part(12)
	if err != nil || !there || r.control&labelThere == 0 {
		return r, err
	}
	_, all, err := readList(marks)
	for _, e := range all {
		if e.kind == labelEntry {
			r.labels = append(r.labels, e)
		}
	}
	return r, err
}

// bytes is the form in which Windows takes rights, with only the parts that are to change.
func (r rights) bytes(list, label bool) []byte {
	control := uint16(0x8000) // everything in one piece
	head := make([]byte, 16)
	var body []byte
	if label {
		control |= labelThere
		binary.LittleEndian.PutUint32(head[8:], uint32(20))
		body = listBytes(2, r.labels)
	}
	if list && !r.noList {
		control |= listThere | r.control&(listFromAbove|listAlone)
		binary.LittleEndian.PutUint32(head[12:], uint32(20+len(body)))
		body = append(body, listBytes(r.form, r.list)...)
	}
	if !r.object { // Windows keeps the sign "it came from above" only when it is asked to
		if label {
			control |= 0x200 | 0x800
		}
		if list && !r.noList {
			control |= 0x100
		}
	}
	b := binary.LittleEndian.AppendUint16([]byte{1, 0}, control)
	return append(append(b, head...), body...)
}

// here is the label that counts for the file or folder itself. ok is false when there is none.
func (r rights) here() (e entry, ok bool) {
	for _, e := range r.labels {
		if e.flags&notHere == 0 {
			return e, true
		}
	}
	return entry{}, false
}

// handed are the labels that a new file or folder in this folder gets.
func (r rights) handed(folder bool) []entry {
	for _, e := range r.labels {
		if folder && e.flags&toFolders != 0 {
			return []entry{e.with(everything | fromAbove)}
		}
		if !folder && e.flags&toFiles != 0 {
			return []entry{e.with(fromAbove)}
		}
	}
	return nil
}

// down are the flags of an entry for a file or a folder. root is the folder itself that the person chose.
func (r rights) down(folder, root bool) (flags byte) {
	if folder {
		flags = everything
	}
	if !root && r.control&listAlone == 0 {
		flags |= fromAbove
	}
	return flags
}

// give lets the commands with this number change a file or folder. stale names the numbers of other work folders that have
// nothing to do here any more. It says whether that changed the list.
func (r *rights) give(number string, mask uint32, folder, root bool, stale func(number string) bool) bool {
	if r.noList {
		return false // everybody may do everything already, and a list would lock the person out
	}
	before := len(r.list)
	r.list = slices.DeleteFunc(r.list, func(e entry) bool {
		return e.who != number && strings.HasPrefix(e.who, works) && stale(e.who)
	})
	changed := len(r.list) != before
	want := newEntry(allowEntry, r.down(folder, root), mask, number)
	same := 0
	for _, e := range r.list {
		if e.who == number && (e.kind != allowEntry || e.mask != mask || (e.flags^want.flags)&^fromAbove != 0) {
			same = -1
			break
		} else if e.who == number {
			same++
		}
	}
	if same == 1 {
		return changed
	}
	r.take(number)
	r.add(want)
	return true
}

// add puts an entry behind the ones that were given here and before the ones from above, where Windows expects it.
func (r *rights) add(e entry) {
	at := slices.IndexFunc(r.list, func(e entry) bool { return e.flags&fromAbove != 0 })
	if at < 0 {
		at = len(r.list)
	}
	r.list = slices.Insert(r.list, at, e)
}

// take removes every entry of a number.
func (r *rights) take(number string) bool {
	before := len(r.list)
	r.list = slices.DeleteFunc(r.list, func(e entry) bool { return e.who == number })
	return len(r.list) != before
}

func (r rights) has(number string) bool {
	return slices.ContainsFunc(r.list, func(e entry) bool { return e.who == number })
}

// ofWork says whether it still belongs to a work folder.
func (r rights) ofWork() bool {
	return slices.ContainsFunc(r.list, func(e entry) bool { return strings.HasPrefix(e.who, works) })
}

// setLabels says whether that changed anything. Where a label came from does not matter.
func (r *rights) setLabels(want []entry) bool {
	if slices.EqualFunc(r.labels, want, func(a, b entry) bool {
		return a.who == b.who && a.mask == b.mask && a.flags&^fromAbove == b.flags&^fromAbove
	}) {
		return false
	}
	r.labels = want
	return true
}

// lower puts it on the level of the box. What lies lower already stays there: the box can change that too.
func (r *rights) lower(folder, root bool) bool {
	if e, ok := r.here(); ok && e.level() < boxLevel {
		return false
	}
	return r.setLabels([]entry{newLabel(r.down(folder, root), noChange, boxLevel)})
}

// lowered says whether the box can change it as far as the level goes.
func (r rights) lowered() bool {
	e, ok := r.here()
	return ok && e.level() <= boxLevel
}

// hide closes it for every box. way is a folder on the way to a work folder inside: it can be asked for (Node asks for every
// folder on the way to a script), but not listed.
func (r *rights) hide(folder, way, root bool) bool {
	const all = noChange | noRead | noRun
	flags := byte(0)
	if !root {
		flags = fromAbove
	}
	switch {
	case !folder:
		return r.setLabels([]entry{newLabel(flags, all, usualLevel)})
	case way:
		return r.setLabels([]entry{newLabel(flags, noChange|noRead, usualLevel), newLabel(flags|everything|notHere, all, usualLevel)})
	}
	return r.setLabels([]entry{newLabel(flags|everything, all, usualLevel)})
}

// hidden says whether a box cannot read it.
func (r rights) hidden() bool {
	e, ok := r.here()
	return ok && e.level() > boxLevel && e.mask&(noRead|noRun) == noRead|noRun
}

// ours says whether the label was set by this program.
func (r rights) ours() bool {
	e, ok := r.here()
	return ok && (e.level() == boxLevel || e.level() == usualLevel && e.mask&noRead != 0)
}
