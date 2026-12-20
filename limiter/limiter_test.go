package limiter

import (
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestKey(t *testing.T) {
	cases := map[string]string{
		"198.51.100.7":            "198.51.100.7",
		"::ffff:198.51.100.7":     "198.51.100.7",
		"2001:db8:1:2:aaaa::1":    "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff::9999": "2001:db8:1:2::/64",
		"user:42":                 "user:42",
	}
	for in, want := range cases {
		if got := Key(in); got != want {
			t.Errorf("Key(%q) = %q, erwartet %q", in, got, want)
		}
	}
}

func TestLimits(t *testing.T) {
	for name, c := range map[string]struct {
		l   *Limiter
		max int
	}{
		"NewLogin":   {NewLogin(), 10},
		"NewAccount": {NewAccount(), 30},
	} {
		for i := range c.max {
			if !c.l.Allow("a") {
				t.Fatalf("%s: schon nach %d Fehlversuchen gesperrt", name, i)
			}
			c.l.Fail("a")
		}
		if c.l.Allow("a") {
			t.Errorf("%s: nach %d Fehlversuchen nicht gesperrt", name, c.max)
		}
		if !c.l.Allow("b") {
			t.Errorf("%s: anderer Schlüssel ist mitgesperrt", name)
		}
		c.l.Reset("a")
		if !c.l.Allow("a") {
			t.Errorf("%s: nach Reset noch gesperrt", name)
		}
	}
}

// Wer innerhalb seines /64 die Adresse wechselt, bleibt gesperrt.
func TestIPv6Prefix(t *testing.T) {
	l := NewLogin()
	for i := range l.max {
		l.Fail(fmt.Sprintf("2001:db8:1:2::%x", i+1))
	}
	if l.Allow("2001:db8:1:2::ffff") {
		t.Error("andere Adresse im selben /64 ist nicht gesperrt")
	}
	if !l.Allow("2001:db8:1:3::1") {
		t.Error("anderes /64 ist fälschlich gesperrt")
	}
}

func TestWindowExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := New(1, 15*time.Minute)
		l.Fail("a")
		time.Sleep(15*time.Minute - time.Second)
		if l.Allow("a") {
			t.Error("Sperre endet zu früh")
		}
		time.Sleep(time.Second)
		if !l.Allow("a") {
			t.Error("Sperre endet nicht")
		}
	})
}

func TestSweep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewLogin()
		for i := range maxEntries {
			l.Fail(fmt.Sprint("k", i))
		}
		time.Sleep(time.Hour)
		l.Fail("neu")
		if n := len(l.failures); n != 1 {
			t.Errorf("%d Einträge nach dem Aufräumen, erwartet 1", n)
		}
	})
}

func TestConcurrent(t *testing.T) {
	l := New(1000, time.Hour)
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			for range 100 {
				l.Allow("a")
				l.Fail("a")
			}
		})
	}
	wg.Wait()
	if n := len(l.failures["a"]); n != 1000 {
		t.Errorf("%d Fehlversuche gezählt, erwartet 1000", n)
	}
}
