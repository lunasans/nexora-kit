// Package limiter sperrt nach zu vielen Fehlversuchen, etwa bei der Anmeldung.
//
// Die Zähler liegen nur im Speicher – nach einem Neustart beginnen sie neu.
package limiter

import (
	"net/netip"
	"sync"
	"time"
)

// maxEntries: Ab so vielen Einträgen werden abgelaufene sofort aufgeräumt –
// sonst wüchse die Map mit jeder neuen Angreifer-IP weiter.
const maxEntries = 10000

// Limiter zählt Fehlversuche je Schlüssel (IP-Adresse oder Konto) in einem
// gleitenden Zeitfenster. Er darf aus mehreren Goroutinen benutzt werden.
type Limiter struct {
	mu       sync.Mutex
	failures map[string][]time.Time
	max      int
	window   time.Duration
}

// New erlaubt weniger als max Fehlversuche je Schlüssel innerhalb von window;
// ab dem max-ten ist der Schlüssel gesperrt.
func New(max int, window time.Duration) *Limiter {
	return &Limiter{failures: map[string][]time.Time{}, max: max, window: window}
}

// NewLogin zählt pro IP: gesperrt nach 10 Fehlversuchen in 15 Minuten.
func NewLogin() *Limiter { return New(10, 15*time.Minute) }

// NewAccount zählt pro Konto statt pro IP – gegen Angriffe von vielen Adressen
// aus. Das Limit (30 in 15 Minuten) ist bewusst höher als pro IP: Wer es
// erreicht, sperrt auch den echten Nutzer aus.
func NewAccount() *Limiter { return New(30, 15*time.Minute) }

// Key fasst IPv6-Adressen zu ihrem /64-Netz zusammen. Ein einzelner Anschluss
// bekommt meist ein ganzes /64 und könnte sonst mit jeder Anfrage eine neue
// Adresse nehmen. Was keine IP ist (etwa ein Konto), bleibt unverändert.
//
// Allow, Fail und Reset rufen Key selbst auf.
func Key(s string) string {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	prefix, _ := addr.Prefix(64)
	return prefix.String()
}

// Allow meldet, ob für den Schlüssel noch ein Versuch erlaubt ist.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.recent(Key(key))) < l.max
}

// Fail zählt einen Fehlversuch.
func (l *Limiter) Fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	key = Key(key)
	if len(l.failures) >= maxEntries {
		l.sweep()
	}
	l.failures[key] = append(l.recent(key), time.Now())
}

// Reset vergisst alle Fehlversuche, etwa nach erfolgreicher Anmeldung.
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.failures, Key(key))
}

// sweep entfernt alle Einträge ohne Fehlversuch im Zeitfenster. Aufruf nur mit l.mu.
func (l *Limiter) sweep() {
	for key := range l.failures {
		l.recent(key)
	}
}

// recent entfernt Fehlversuche außerhalb des Zeitfensters. Aufruf nur mit l.mu.
func (l *Limiter) recent(key string) []time.Time {
	cutoff := time.Now().Add(-l.window)
	kept := l.failures[key][:0]
	for _, t := range l.failures[key] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(l.failures, key)
		return nil
	}
	l.failures[key] = kept
	return kept
}
