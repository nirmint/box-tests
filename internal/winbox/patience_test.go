package winbox

import (
	"errors"
	"testing"
	"time"
)

func TestPatiently(t *testing.T) {
	now, never := errors.New("somebody holds it for now"), errors.New("it will never work")
	forNow := func(err error) bool { return err == now }
	real := patience
	defer func() { patience = real }()
	if real != 2*time.Second {
		t.Errorf("it waits %s at the most", real)
	}
	patience = 200 * time.Millisecond

	tries := 0
	if err := patiently(func() error {
		if tries++; tries < 4 {
			return now
		}
		return nil
	}, forNow); err != nil || tries != 4 {
		t.Errorf("held for a moment: %v after %d tries", err, tries)
	}
	tries = 0
	if err := patiently(func() error { tries++; return never }, forNow); err != never || tries != 1 {
		t.Errorf("an error that stays: %v after %d tries", err, tries)
	}
	begin := time.Now()
	err := patiently(func() error { return now }, forNow)
	if took := time.Since(begin); err != now || took < patience || took > patience+time.Second {
		t.Errorf("held for ever: %v after %s", err, took)
	}
}
