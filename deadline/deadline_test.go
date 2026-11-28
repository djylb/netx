package deadline

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/djylb/timeshim"
)

func TestDeadlineStopReleasesTimer(t *testing.T) {
	d := New(Config{})
	defer d.Stop()
	future := time.Now().Add(time.Hour)
	d.Set(future)
	d.Stop()
	if d.timer != nil {
		t.Fatal("deadline timer was kept after Stop")
	}
	d.Set(future)
	if d.timer != nil {
		t.Fatal("Set armed a stopped deadline")
	}
}

func TestDeadlineReset(t *testing.T) {
	var d Deadline
	defer d.Stop()
	first := d.Done()
	if d.Err() != nil {
		t.Fatal("zero Deadline expired")
	}
	d.Set(time.Now().Add(time.Hour))
	d.Set(time.Time{})
	if d.Done() != first || d.Err() != nil {
		t.Fatal("clearing changed a pending wait")
	}
	d.Set(time.Unix(1, 0))
	if !isClosed(first) {
		t.Fatal("setting a past deadline left a waiter blocked")
	}
	d.Set(time.Time{})
	if d.Done() == first || d.Err() != nil {
		t.Fatal("clearing an expired deadline did not rearm")
	}
}

func TestDeadlineUsesClock(t *testing.T) {
	fake := timeshim.NewFake(time.Unix(1, 0))
	d := New(Config{Clock: fake})
	defer d.Stop()
	wait := d.Done()
	d.Set(fake.Now().Add(time.Second))
	fake.Advance(time.Second / 2)
	d.Set(fake.Now().Add(time.Second))
	fake.Advance(time.Second / 2)
	if isClosed(wait) || d.Err() != nil {
		t.Fatal("previous expiry closed a moved deadline")
	}
	fake.Advance(time.Second / 2)
	if !isClosed(wait) || !errors.Is(d.Err(), os.ErrDeadlineExceeded) {
		t.Fatal("moving deadline did not expire on the same channel")
	}
}
