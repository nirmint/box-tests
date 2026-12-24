package winbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"nirmint/internal/fsx"
	"nirmint/internal/phonetext"
)

// Rights on folders. Windows keeps the rights with every single file, so a big folder takes its time: a work folder is gone
// through once, and a mark on the folder itself says that everything in it is done. Two things tell what was changed:
//
//   - the list of folders, a small file of the agent: WHERE rights were changed. A folder is written there first and taken out
//     last.
//   - the mark in the folder's own rights: that everything in it has its rights. It is set last and taken away first.
//
// So a power cut in the middle leaves a folder that is on the list and has no mark (it is gone through again) or stands among
// the ones that are being taken back (that goes on). Neither needs to know how far it had come.

// disk opens files and folders. Windows' own is in disk_windows.go, the tests have one in memory.
type disk interface {
	// open opens what a path really leads to.
	open(path string) (place, spot, error)
	// gone says that there is nothing at the path although its drive is there.
	gone(path string) bool
}

// place says where something is.
type place struct {
	asked  string // the path that was given, in whole names (Windows also takes short ones like RUNNER~1)
	path   string // the real one, without links
	number string // as a work folder
	folder bool
}

// spot is an open file or folder. It stays the same one, whatever happens to its name.
type spot interface {
	rights() (rights, error)
	change(r rights, list, label bool) error
	names() int // of a file: how many it has
	each(func(item) error) error
	open(item) (spot, error)
	shut(item) bool // this person cannot read it either
	flush()
	close()
}

// item is what a folder says about something in it.
type item struct {
	name   string
	id     uint64 // its number on the drive, 0 = unknown
	folder bool   // things can lie in it. A link to a folder is none: nobody goes through it
}

// Paths of Windows, also when a test on another system speaks about them.

func fold(path string) string { return strings.ToLower(strings.TrimRight(path, `\`)) }

func same(a, b string) bool { return fold(a) == fold(b) }

func inside(path, folder string) bool { return strings.HasPrefix(fold(path), fold(folder)+`\`) }

func join(folder, name string) string { return strings.TrimRight(folder, `\`) + `\` + name }

// above is the folder that something lies in, "" for a drive.
func above(path string) string {
	path = strings.TrimRight(path, `\`)
	at := strings.LastIndexByte(path, '\\')
	if at <= 0 {
		return ""
	}
	if up := path[:at]; !strings.HasSuffix(up, ":") {
		return up
	}
	return path[:at+1]
}

// folders is the list of folders whose rights were changed.
type folders struct {
	Work    []string `json:"work,omitempty"`    // a bot may change them
	Hidden  []string `json:"hidden,omitempty"`  // no bot sees them
	Leaving []string `json:"leaving,omitempty"` // of both kinds: it is being taken back
}

func has(list []string, path string) bool {
	return slices.ContainsFunc(list, func(p string) bool { return same(p, path) })
}

func add(list *[]string, path string) bool {
	if has(*list, path) {
		return false
	}
	*list = append(*list, path)
	return true
}

// without is a new list, so a copy of the old one stays whole.
func without(list []string, path string) (out []string) {
	for _, p := range list {
		if !same(p, path) {
			out = append(out, p)
		}
	}
	return out
}

func (f folders) without(path string) folders {
	return folders{without(f.Work, path), without(f.Hidden, path), without(f.Leaving, path)}
}

// conflict finds a folder that would be hidden from one bot and open for another: there is one label for all.
func (f folders) conflict(work, hidden []place) (string, bool) {
	closest := func(path string, list []string) (found string) {
		for _, h := range list {
			if (same(path, h) || inside(path, h)) && len(fold(h)) > len(fold(found)) {
				found = h
			}
		}
		return found
	}
	var ours []string
	for _, h := range hidden {
		ours = append(ours, h.path)
	}
	for _, w := range work {
		if h := closest(w.path, f.Hidden); h != "" && !same(h, closest(w.path, ours)) && !inside(closest(w.path, ours), h) {
			return h, true
		}
	}
	for _, h := range hidden {
		if has(f.Work, h.path) && !slices.ContainsFunc(work, func(w place) bool { return same(w.path, h.path) }) {
			return h.path, true
		}
	}
	return "", false
}

// hides says whether something new at this place would be hidden.
func (f folders) hides(path string) (hidden bool) {
	closest := 0
	for i, list := range [][]string{f.Hidden, f.Work} {
		for _, p := range list {
			if (same(path, p) || inside(path, p)) && len(fold(p)) >= closest {
				closest, hidden = len(fold(p)), i == 0
			}
		}
	}
	return hidden
}

// around is what a walk must know about the other folders of the list, by folded path.
type around struct {
	work, hidden map[string]bool
	ways         map[string]bool // hidden folders on the way to a work folder inside
	holds        map[string]bool // folders with a hidden one directly in them
}

func (f folders) around() around {
	a := around{map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}}
	for _, w := range f.Work {
		a.work[fold(w)] = true
		for _, h := range f.Hidden {
			for up := w; inside(up, h); {
				up = above(up)
				a.ways[fold(up)] = true
			}
		}
	}
	for _, h := range f.Hidden {
		a.hidden[fold(h)] = true
		a.holds[fold(above(h))] = true
	}
	return a
}

// mask is the right on a folder and on what lies in it. Where a hidden thing lies directly in the folder, the right to delete
// what lies inside is missing: with it a command could take the hidden thing away and put its own there.
func (a around) mask(path string) uint32 {
	if a.holds[fold(path)] {
		return changeRight
	}
	return changeRight | deleteIn
}

type step int

const (
	leave step = iota // it is not our business, with everything in it
	enter             // only what lies in it
	look
)

// walk goes through everything in a folder. Each thing is opened inside the open folder it was found in, and never through a
// link: a command that swaps a folder for a link in the middle of it leads nobody astray.
type walk struct {
	before func(path string, it item) step
	// look works on one thing. up are the rights of the folder it lies in, and what it returns counts for what lies inside.
	look func(path string, it item, s spot, up rights) (rights, error)
	// failed decides about something that could not be opened or changed: nil goes on.
	failed func(path string, it item, in spot, err error) error
	tell   func()
}

func (w walk) through(ctx context.Context, path string, s spot, up rights) error {
	return s.each(func(it item) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if w.tell != nil {
			w.tell()
		}
		path := join(path, it.name)
		what := w.before(path, it)
		if what == leave {
			return nil
		}
		child, err := s.open(it)
		if err != nil {
			return w.failed(path, it, s, err)
		}
		defer child.close()
		var here rights
		if what == look {
			if here, err = w.look(path, it, child, up); err != nil {
				if err = w.failed(path, it, s, err); err != nil {
					return err
				}
			}
		}
		if !it.folder {
			return nil
		}
		if err := w.through(ctx, path, child, here); err != nil {
			if ctx.Err() != nil || errors.Is(err, errStop) {
				return err
			}
			return w.failed(path, it, s, err)
		}
		return nil
	})
}

// errStop ends a walk that may not go on.
var errStop = errors.New("the walk cannot go on")

// count says how many things lie in a folder, for the progress number.
func count(ctx context.Context, path string, s spot, before func(path string, it item) step) (n int) {
	walk{
		before: func(path string, it item) step {
			n++
			if !it.folder || before(path, it) == leave {
				return leave
			}
			return enter
		},
		failed: func(string, item, spot, error) error { return nil },
	}.through(ctx, path, s, rights{})
	return n
}

// keeper gives rights, hides and takes back.
type keeper struct {
	disk   disk
	list   func() string          // where the list of folders is
	refuse func(path string) bool // folders that never become a work folder

	walking sync.Mutex // only one walk through new folders at a time
	mu      sync.Mutex
	looked  map[string]*looked
}

// looked is what was found in order in one folder since this program started, by number on the drive. In a hidden folder the
// value says that it was a folder on the way to a work folder.
type looked struct {
	sync.Mutex
	seen map[uint64]bool
}

func (k *keeper) read() (f folders, err error) {
	b, err := os.ReadFile(k.list())
	if errors.Is(err, fs.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return f, err
	}
	if json.Unmarshal(b, &f) != nil { // every start brings its own folders again, so a new list is as good
		return folders{}, os.Rename(k.list(), k.list()+".damaged")
	}
	return f, nil
}

func (k *keeper) save(f folders) error {
	b, err := json.MarshalIndent(f, "", " ")
	if err != nil {
		return err
	}
	return fsx.WriteFileAtomic(k.list(), append(b, '\n'))
}

// alone holds the list for one change, also against a second agent of this person. The system itself lets go of the lock when a
// program ends, however that happens.
func (k *keeper) alone(ctx context.Context, change func(f folders) error) error {
	k.walking.Lock()
	defer k.walking.Unlock()
	if err := fsx.MkdirPrivate(filepath.Dir(k.list())); err != nil {
		return err
	}
	for {
		release, err := fsx.TryLock(k.list() + ".lock")
		if err == nil {
			defer release()
			break
		} else if !errors.Is(err, fsx.ErrLocked) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	f, err := k.read()
	if err != nil {
		return err
	}
	return change(f)
}

// find says where the folders of a command really are. A hidden folder that is not there needs no hiding, a work folder must be
// there.
func (k *keeper) find(write, hide []string) (work, hidden []place, err error) {
	for _, path := range write {
		p, s, err := k.disk.open(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, phonetext.Error(phonetext.WindowsBoxMissing.Text(path))
		} else if err != nil {
			return nil, nil, err
		}
		s.close()
		switch {
		case !p.folder:
			return nil, nil, phonetext.Error(phonetext.WindowsBoxMissing.Text(path))
		case !same(p.asked, p.path): // a command could have put a link there
			return nil, nil, phonetext.Error(phonetext.WindowsBoxLink.Text(path, p.path))
		case k.refuse(p.path):
			return nil, nil, phonetext.Error(phonetext.WindowsBoxSystem.Text(path))
		}
		work = append(work, p)
	}
	for _, path := range hide {
		p, s, err := k.disk.open(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, nil, cannotHide(path, err)
		}
		s.close()
		if slices.ContainsFunc(work, func(w place) bool { return same(w.path, p.path) }) {
			continue // the caller chose it to work in
		}
		hidden = append(hidden, p)
	}
	return work, hidden, nil
}

func cannotHide(path string, err error) error {
	if errors.Is(err, errStop) { // it was said already
		return err
	}
	return fmt.Errorf("%w%w", phonetext.Error(phonetext.WindowsBoxCannotHide.Text(path, phonetext.Cause(err))), silent{err, errStop})
}

// silent adds errors to another one without their words.
type silent [2]error

func (silent) Error() string     { return "" }
func (s silent) Unwrap() []error { return s[:] }

// at opens a place again and makes sure that it still is the same one.
func (k *keeper) at(p place) (spot, error) {
	now, s, err := k.disk.open(p.path)
	if err != nil {
		return nil, err
	}
	if now.number != p.number || !same(now.path, p.path) {
		s.close()
		return nil, fmt.Errorf("%s was replaced a moment ago", p.path)
	}
	return s, nil
}

// ready says whether everything in a work folder has its rights already.
func (k *keeper) ready(p place) bool {
	s, err := k.at(p)
	if err != nil {
		return false
	}
	defer s.close()
	r, err := s.rights()
	return err == nil && r.has(finished) && r.has(p.number) && r.lowered()
}

// prepare makes the folders of a command ready and says which numbers the command carries. progress may be nil.
func (k *keeper) prepare(ctx context.Context, write, hide []string, progress func(done, total int)) (numbers []string, err error) {
	work, hidden, err := k.find(write, hide)
	if err != nil {
		return nil, err
	}
	f, err := k.read()
	if err != nil {
		return nil, err
	}
	known := func(f folders) bool {
		all := true
		for _, w := range work {
			all = all && has(f.Work, w.path) && !has(f.Leaving, w.path)
		}
		for _, h := range hidden {
			all = all && has(f.Hidden, h.path) && !has(f.Leaving, h.path)
		}
		return all
	}
	refused := func(f folders) error {
		if path, bad := f.conflict(work, hidden); bad {
			return phonetext.Error(phonetext.WindowsBoxHidden.Text(path))
		}
		return nil
	}
	if err := refused(f); err != nil {
		return nil, err
	}
	tell := k.progress(ctx, work, hidden, f, progress)
	unready := slices.ContainsFunc(work, func(w place) bool { return !k.ready(w) })
	if unready || !known(f) {
		err := k.alone(ctx, func(now folders) error {
			f = now
			if err := refused(f); err != nil {
				return err
			}
			if !known(f) {
				for _, w := range work {
					add(&f.Work, w.path)
					f.Leaving = without(f.Leaving, w.path)
				}
				for _, h := range hidden {
					add(&f.Hidden, h.path)
					f.Leaving = without(f.Leaving, h.path)
				}
				if err := k.save(f); err != nil {
					return err
				}
			}
			for _, w := range work {
				if !k.ready(w) {
					if err := k.give(ctx, w, f, tell); errors.Is(err, fs.ErrPermission) { // nothing was changed
						return errors.Join(err, k.save(f.without(w.path)))
					} else if err != nil {
						return err
					}
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	a := f.around()
	for _, h := range hidden {
		if err := k.hide(ctx, h, a, tell); err != nil {
			return nil, err
		}
	}
	for _, w := range work {
		k.welcome(ctx, w, f)
		numbers = append(numbers, w.number)
	}
	return numbers, nil
}

// progress counts what there is to do and gives back the function that counts it off.
func (k *keeper) progress(ctx context.Context, work, hidden []place, f folders, progress func(done, total int)) func() {
	if progress == nil {
		return func() {}
	}
	total, done, a := 0, 0, f.around()
	one := func(p place, skip map[string]bool) {
		if s, err := k.at(p); err == nil {
			total += count(ctx, p.path, s, func(path string, it item) step {
				if skip[fold(path)] {
					return leave
				}
				return enter
			})
			s.close()
		}
	}
	for _, w := range work {
		if !k.ready(w) {
			one(w, a.hidden)
		}
	}
	for _, h := range hidden {
		one(h, a.work)
	}
	progress(0, total)
	return func() {
		if done++; done%100 == 0 || done == total {
			progress(min(done, total), total)
		}
	}
}

// giving is the walk that lets the commands with the folder's number change everything in it. Something in it whose rights this
// person may not change stays as it is: the commands cannot change that, which is the safe side. stale says which numbers have no
// business at a path, for example on a folder that is a copy of another bot's.
func (k *keeper) giving(p place, f folders) (w walk, a around, stale func(path string) func(number string) bool) {
	a = f.around()
	owner := map[string]string{} // which folder a number belongs to
	for _, w := range f.Work {
		if p, s, err := k.disk.open(w); err == nil {
			owner[p.number] = p.path
			s.close()
		}
	}
	stale = func(path string) func(string) bool {
		return func(number string) bool {
			of, ok := owner[number]
			return !ok || !same(path, of) && !inside(path, of)
		}
	}
	return walk{
		before: func(path string, it item) step {
			if a.hidden[fold(path)] {
				return leave
			}
			return look
		},
		look: func(path string, it item, s spot, _ rights) (rights, error) {
			if !it.folder && s.names() > 1 { // its other name may lie outside, where the commands may change nothing
				return rights{}, nil
			}
			r, err := s.rights()
			if err != nil {
				return r, err
			}
			list, label := r.give(p.number, a.mask(path), it.folder, false, stale(path)), r.lower(it.folder, false)
			if list || label {
				err = s.change(r, list, label)
			}
			return r, err
		},
		failed: func(string, item, spot, error) error { return nil },
	}, a, stale
}

func (k *keeper) give(ctx context.Context, p place, f folders, tell func()) error {
	s, err := k.at(p)
	if err != nil {
		return err
	}
	defer s.close()
	w, a, stale := k.giving(p, f)
	r, err := s.rights()
	if err != nil {
		return err
	}
	if r.noList { // the marks need one: this one says the same
		r.noList, r.list = false, []entry{newEntry(allowEntry, everything, 0x1F01FF, "S-1-1-0")}
	}
	r.take(finished)
	r.give(p.number, a.mask(p.path), true, true, stale(p.path))
	r.lower(true, true)
	if err := s.change(r, true, true); errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("%w%w", phonetext.Error(phonetext.WindowsBoxOwner.Text(p.path)), silent{err, err})
	} else if err != nil {
		return err
	}
	w.tell = tell
	if err := w.through(ctx, p.path, s, r); err != nil {
		return err
	}
	if r, err = s.rights(); err != nil {
		return err
	}
	r.take(finished)
	r.add(newEntry(allowEntry, 0, seeRights, finished))
	return s.change(r, true, false)
}

// welcome gives their rights to things that were moved into a work folder since. Windows leaves a thing that is moved the rights
// it had, so the commands could not change it, and when it comes from a hidden folder not even read it. Only what lies directly
// in the work folder is looked at, because this happens at every start. When it fails the commands can do less, not more.
func (k *keeper) welcome(ctx context.Context, p place, f folders) {
	l := k.look(p)
	l.Lock()
	defer l.Unlock()
	s, err := k.at(p)
	if err != nil {
		return
	}
	defer s.close()
	w, _, _ := k.giving(p, f)
	s.each(func(it item) error {
		path := join(p.path, it.name)
		if _, known := l.seen[it.id]; known || w.before(path, it) == leave {
			return nil
		}
		child, err := s.open(it)
		if err != nil {
			return nil
		}
		defer child.close()
		r, err := child.rights()
		if err == nil && !(r.has(p.number) && r.lowered()) {
			if it.folder { // first what lies in it: when the power goes in the middle, the folder itself still looks new
				err = w.through(ctx, path, child, r)
			}
			if err == nil {
				_, err = w.look(path, it, child, r)
			}
		}
		if err == nil && it.id != 0 {
			l.seen[it.id] = false
		}
		return ctx.Err()
	})
}

// look is what is known about a folder since this program started.
func (k *keeper) look(p place) *looked {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.looked == nil {
		k.looked = map[string]*looked{}
	}
	l := k.looked[fold(p.path)]
	if l == nil {
		l = &looked{seen: map[uint64]bool{}}
		k.looked[fold(p.path)] = l
	}
	return l
}

// hide closes everything in a hidden folder. It looks at the whole folder each time, because a file that is moved in keeps the
// rights it had before; what it found closed already it only counts by its number.
func (k *keeper) hide(ctx context.Context, p place, a around, tell func()) error {
	l := k.look(p)
	l.Lock()
	defer l.Unlock()
	s, err := k.at(p)
	if err != nil {
		return cannotHide(p.path, err)
	}
	defer s.close()
	if err := k.guard(p, a); err != nil {
		return cannotHide(p.path, err)
	}
	r, err := s.rights()
	if err == nil && r.hide(p.folder, a.ways[fold(p.path)], true) {
		err = s.change(r, false, true)
	}
	if err != nil {
		return cannotHide(p.path, err)
	}
	if !p.folder {
		return nil
	}
	err = walk{
		before: func(path string, it item) step {
			name := fold(path)
			if a.work[name] {
				return leave
			}
			if way, ok := l.seen[it.id]; !ok || way != a.ways[name] || it.id == 0 {
				return look
			} else if it.folder {
				return enter
			}
			return leave
		},
		look: func(path string, it item, s spot, _ rights) (rights, error) {
			way := a.ways[fold(path)]
			r, err := s.rights()
			if err == nil && r.hide(it.folder, way, false) {
				err = s.change(r, false, true)
			}
			if err == nil {
				l.seen[it.id] = way
			}
			return r, err
		},
		failed: func(path string, it item, in spot, err error) error {
			if errors.Is(err, errStop) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return err
			}
			if errors.Is(err, fs.ErrNotExist) || in.shut(it) {
				return nil
			}
			return cannotHide(path, err)
		},
		tell: tell,
	}.through(ctx, p.path, s, r)
	if err != nil && ctx.Err() == nil {
		return cannotHide(p.path, err)
	}
	return err
}

// guard takes the right to delete what lies inside away from the folder around a hidden thing, when that folder is a bot's.
func (k *keeper) guard(p place, a around) error {
	up := above(p.path)
	if up == "" {
		return nil
	}
	_, s, err := k.disk.open(up)
	if err != nil {
		return nil // nobody gave rights there
	}
	defer s.close()
	r, err := s.rights()
	if err != nil || !r.ofWork() {
		return nil
	}
	changed := false
	for i, e := range r.list {
		if strings.HasPrefix(e.who, works) && e.mask&deleteIn != 0 {
			r.list[i], changed = newEntry(e.kind, e.flags, e.mask&^deleteIn, e.who), true
		}
	}
	if !changed {
		return nil
	}
	return s.change(r, true, false)
}

// release takes back what was done to a work folder or to a hidden folder. Other folders of the list that lie inside stay as
// they are. A folder that is gone is only taken from the list.
func (k *keeper) release(ctx context.Context, path string, progress func(done, total int)) error {
	return k.alone(ctx, func(f folders) error {
		p, s, err := k.disk.open(path)
		if errors.Is(err, fs.ErrNotExist) {
			return k.save(f.without(path))
		} else if err != nil {
			return err
		}
		s.close()
		if add(&f.Leaving, p.path) {
			if err := k.save(f); err != nil {
				return err
			}
		}
		tell := func() {}
		if progress != nil {
			tell = k.progress(ctx, nil, []place{p}, folders{}, progress)
		}
		return k.leave(ctx, p, f, tell)
	})
}

func (k *keeper) leave(ctx context.Context, p place, f folders, tell func()) error {
	if err := k.take(ctx, p, f, tell); err != nil {
		return err
	}
	k.mu.Lock()
	delete(k.looked, fold(p.path))
	k.mu.Unlock()
	return k.save(f.without(p.path))
}

func (k *keeper) take(ctx context.Context, p place, f folders, tell func()) error {
	s, err := k.at(p)
	if err != nil {
		return err
	}
	defer s.close()
	r, err := s.rights()
	if err != nil {
		return err
	}
	var up rights
	if _, above, err := k.disk.open(above(p.path)); err == nil {
		up, _ = above.rights()
		above.close()
	}
	a, hidden := f.without(p.path).around(), has(f.Hidden, p.path) && !has(f.Work, p.path)
	clean := func(r *rights, folder bool, up rights) (list, label bool) {
		if !hidden {
			list = r.take(p.number)
		}
		if e, ok := r.here(); ok && r.ours() && (hidden && e.level() == usualLevel || !hidden && e.level() == boxLevel && !r.ofWork()) {
			label = r.setLabels(up.handed(folder))
		}
		return list, label
	}
	marked := r.take(finished)
	list, label := clean(&r, p.folder, up)
	if marked || list || label {
		if err := s.change(r, marked || list, label); err != nil {
			return err
		}
	}
	if p.folder {
		err = walk{
			before: func(path string, it item) step {
				if hidden && (a.work[fold(path)] || a.hidden[fold(path)]) {
					return leave
				}
				return look
			},
			look: func(path string, it item, s spot, up rights) (rights, error) {
				r, err := s.rights()
				if err != nil {
					return r, err
				}
				if list, label := clean(&r, it.folder, up); list || label {
					err = s.change(r, list, label)
				}
				return r, err
			},
			failed: func(string, item, spot, error) error { return nil },
			tell:   tell,
		}.through(ctx, p.path, s, r)
	}
	s.flush() // the drive must know it before the list forgets the folder
	return err
}

// resume finishes what a power cut or a hard stop left half done: rights that were being given are given, those that were being
// taken back are taken back. It also closes what was moved into a hidden folder since, so the first command does not wait.
func (k *keeper) resume(ctx context.Context) error {
	f, err := k.read()
	if err != nil {
		return err
	}
	todo := func(f folders) (open, gone []string) {
		for _, w := range slices.Concat(f.Leaving, f.Work, f.Hidden) {
			p, s, err := k.disk.open(w)
			if err != nil {
				if k.disk.gone(w) {
					gone = append(gone, w)
				}
				continue
			}
			s.close()
			if has(f.Leaving, w) || has(f.Work, w) && !k.ready(p) {
				add(&open, w)
			}
		}
		return open, gone
	}
	finish := func(now folders) error {
		f = now
		open, gone := todo(f)
		for _, path := range gone {
			f = f.without(path)
		}
		if len(gone) > 0 {
			if err := k.save(f); err != nil {
				return err
			}
		}
		for _, path := range open {
			p, s, err := k.disk.open(path)
			if err != nil {
				continue
			}
			s.close()
			if has(f.Leaving, path) {
				if err = k.leave(ctx, p, f, func() {}); err == nil {
					f = f.without(path)
				}
			} else {
				err = k.give(ctx, p, f, func() {})
			}
			if ctx.Err() != nil {
				return ctx.Err()
			} else if err != nil {
				continue // the next command in this folder tries again and says why
			}
		}
		return nil
	}
	if open, gone := todo(f); len(open)+len(gone) > 0 {
		if err := k.alone(ctx, finish); err != nil {
			return err
		}
	}
	a := f.around()
	for _, path := range f.Hidden {
		if p, s, err := k.disk.open(path); err == nil {
			s.close()
			k.hide(ctx, p, a, func() {}) // a command that must not see it does the same, and does not run when that fails
		}
	}
	return ctx.Err()
}
