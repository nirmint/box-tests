//go:build !windows

package winbox

import (
	"context"
	"errors"
	"io"
)

// On other systems there is nothing here: Linux and the Mac have boxes of their own.
var errOnlyWindows = errors.New("this closed box is for Windows only")

type Proc struct{}

func (*Proc) PID() int           { return 0 }
func (*Proc) Wait() (int, error) { return -1, errOnlyWindows }
func (*Proc) Kill() error        { return nil }

func Start(Rules, string, []string, []string, io.Reader, io.Writer, io.Writer) (*Proc, error) {
	return nil, errOnlyWindows
}
func Prepare(context.Context, Rules, func(done, total int)) error  { return errOnlyWindows }
func Release(context.Context, string, func(done, total int)) error { return errOnlyWindows }
func Given() ([]string, error)                                     { return nil, nil }
func Check(context.Context, string) error                          { return errOnlyWindows }
func Wrote(string)                                                 {}
