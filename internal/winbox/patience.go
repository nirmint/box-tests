package winbox

import "time"

// How long this program waits for another one that holds a new file for a moment, as antivirus programs do.
var (
	patience = 2 * time.Second
	pause    = 25 * time.Millisecond
)

// patiently tries something again while it fails only for now.
func patiently(try func() error, forNow func(error) bool) (err error) {
	for begin := time.Now(); ; time.Sleep(pause) {
		if err = try(); err == nil || !forNow(err) || time.Since(begin) >= patience {
			return err
		}
	}
}
