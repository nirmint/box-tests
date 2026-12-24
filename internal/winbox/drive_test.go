package winbox

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"
)

// drive is a small drive in memory that keeps rights and labels the way Windows does. Its power can be cut before any change.
type drive struct {
	t      *testing.T
	root   *node
	last   uint64
	left   int // changes until the power goes; below zero: never
	opened int
	short  map[string]string // short names of folders and the long ones
	during func(path string) // called when a folder's things are listed: somebody else is at work at the same time
}

type node struct {
	id      uint64
	name    string
	folder  bool
	link    string
	files   map[string]*node
	up      *node
	names   int
	have    rights
	foreign bool // this person may not change its rights
	secret  bool // this person cannot read it either
}

var errPower = errors.New("the power went")

func newDrive(t *testing.T) *drive {
	d := &drive{t: t, left: -1}
	d.root = &node{folder: true, name: "C:", files: map[string]*node{}, have: rights{control: listThere, list: usualList(everything)}}
	return d
}

// usualList are the rights of the person, the system and the administrators.
func usualList(flags byte) (list []entry) {
	for _, who := range []string{"S-1-5-18", "S-1-5-32-544", "S-1-5-21-1-2-3-1001"} {
		list = append(list, newEntry(allowEntry, flags, 0x1F01FF, who))
	}
	return list
}

// find follows links on the way, and at the end too when it is told so.
func (d *drive) find(path string, last bool) (*node, string) {
	path = strings.TrimPrefix(path, `\\?\`)
	at, real := d.root, "C:"
	parts := strings.Split(strings.TrimRight(path, `\`), `\`)
	for i, part := range parts[1:] {
		if part == "" {
			continue
		}
		next := at.files[strings.ToLower(part)]
		if next == nil {
			return nil, ""
		}
		at, real = next, real+`\`+next.name
		if at.link != "" && (last || i < len(parts)-2) {
			if at, real = d.find(at.link, true); at == nil {
				return nil, ""
			}
		}
	}
	return at, real
}

func (d *drive) node(path string) *node {
	n, _ := d.find(path, false)
	if n == nil {
		d.t.Helper()
		d.t.Fatalf("%s is not there", path)
	}
	return n
}

// make makes files, and folders where the path ends in \, with all folders on the way. They get what the folder above hands down.
func (d *drive) make(paths ...string) {
	for _, path := range paths {
		folder := strings.HasSuffix(path, `\`)
		parts := strings.Split(strings.TrimSuffix(path, `\`), `\`)
		at := d.root
		for i, part := range parts[1:] {
			next := at.files[strings.ToLower(part)]
			if next == nil {
				d.last++
				next = &node{id: d.last, name: part, up: at, names: 1, folder: folder || i < len(parts)-2}
				if next.folder {
					next.files = map[string]*node{}
				}
				next.inherit()
				at.files[strings.ToLower(part)] = next
			}
			at = next
		}
	}
}

func (n *node) inherit() {
	n.have = rights{control: listThere | listFromAbove}
	for _, e := range n.up.have.list {
		if n.folder && e.flags&toFolders != 0 {
			n.have.list = append(n.have.list, e.with(everything|fromAbove))
		} else if !n.folder && e.flags&toFiles != 0 {
			n.have.list = append(n.have.list, e.with(fromAbove))
		}
	}
	n.have.labels = n.up.have.handed(n.folder)
}

// move gives a file or folder another place; it keeps its rights.
func (d *drive) move(from, to string) {
	n := d.node(from)
	delete(n.up.files, strings.ToLower(n.name))
	n.up, n.name = d.node(above(to)), to[strings.LastIndexByte(to, '\\')+1:]
	n.up.files[strings.ToLower(n.name)] = n
}

func (d *drive) link(path, target string) {
	d.make(path)
	n := d.node(path)
	n.link = target
}

// all lists everything with its rights in words.
func (d *drive) all(path string) map[string]string {
	out := map[string]string{}
	var in func(path string, n *node)
	in = func(path string, n *node) {
		out[path] = words(n.have)
		for _, c := range n.files {
			in(path+`\`+c.name, c)
		}
	}
	in(path, d.node(path))
	return out
}

func words(r rights) string {
	var out []string
	for _, e := range append(slices.Clone(r.list), r.labels...) {
		out = append(out, fmt.Sprintf("%d:%x:%x:%s", e.kind, e.flags, e.mask, e.who))
	}
	return strings.Join(out, " ")
}

// box says what a command that carries these numbers may do, by the rules that the proof saw on a real Windows machine.
func (d *drive) box(path string, numbers ...string) (read, change, remove bool) {
	n := d.node(path)
	may := func(n *node, right uint32) bool {
		if e, ok := n.have.here(); (!ok || e.level() > boxLevel) && right != 1 { // no label: the usual level
			return false
		} else if ok && e.level() > boxLevel && e.mask&(noRead|noRun) != 0 && right == 1 {
			return false
		}
		if right == 1 || n.have.noList { // reading is not looked at a second time
			return true
		}
		return slices.ContainsFunc(n.have.list, func(e entry) bool {
			return e.kind == allowEntry && e.flags&notHere == 0 && e.mask&right == right && (slices.Contains(numbers, e.who) || e.who == "S-1-1-0")
		})
	}
	return may(n, 1), may(n, 2), may(n, 0x10000) || n.up != nil && may(n.up, deleteIn)
}

func (d *drive) open(path string) (place, spot, error) {
	d.opened++
	n, real := d.find(path, true)
	if n == nil {
		return place{}, nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
	}
	asked := path
	for short, long := range d.short {
		asked = strings.Replace(asked, short, long, 1)
	}
	return place{asked: asked, path: real, number: folderNumber(0xC0C0, n.id), folder: n.folder}, &handle{d, n}, nil
}

func (d *drive) gone(path string) bool { n, _ := d.find(path, true); return n == nil }

type handle struct {
	d *drive
	n *node
}

func (h *handle) rights() (rights, error) { return readRights(whole(h.n.have)) }

// whole is the form in which Windows hands rights out.
func whole(r rights) []byte {
	b := r.bytes(true, len(r.labels) > 0)
	b[2], b[3] = byte(r.control), byte(r.control>>8)|0x80
	if len(r.labels) > 0 {
		b[2] |= labelThere
	}
	return b
}

func (h *handle) change(r rights, list, label bool) error {
	if h.n.foreign {
		return fs.ErrPermission
	}
	h.d.cut()
	got, err := readRights(r.bytes(list, label))
	if err != nil {
		return err
	}
	if list {
		if got.noList {
			return errors.New("the list was lost")
		}
		h.n.have.noList, h.n.have.list = false, got.list
	}
	if label {
		h.n.have.labels = got.labels
	}
	return nil
}

func (d *drive) cut() {
	if d.left == 0 {
		panic(errPower)
	}
	d.left--
}

func (h *handle) names() int { return h.n.names }

func (h *handle) each(do func(item) error) error {
	if h.n.secret {
		return fs.ErrPermission
	}
	for _, name := range slices.Sorted(maps.Keys(h.n.files)) {
		if n := h.n.files[name]; n != nil {
			if err := do(item{name: n.name, id: n.id, folder: n.folder && n.link == ""}); err != nil {
				return err
			}
			if h.d.during != nil {
				h.d.during(n.name)
			}
		}
	}
	return nil
}

func (h *handle) open(it item) (spot, error) {
	h.d.opened++
	n := h.n.files[strings.ToLower(it.name)]
	if n == nil {
		return nil, fs.ErrNotExist
	}
	if n.secret {
		return nil, fs.ErrPermission
	}
	return &handle{h.d, n}, nil
}

func (h *handle) shut(it item) bool {
	n := h.n.files[strings.ToLower(it.name)]
	return n != nil && n.secret
}

func (h *handle) flush() { h.d.cut() }

func (h *handle) close() {}
