// Package websec ermittelt die echte Client-IP hinter NGINX und Cloudflare und
// setzt Schutz-Header.
//
// RealIP muss in der Middleware-Kette vor Headers und vor jedem Aufruf von
// ClientIP oder IsHTTPS stehen:
//
//	r.Use(websec.RealIP)
//	r.Use(websec.Headers)
package websec

import (
	"context"
	"net"
	"net/http"
	"net/netip"
)

// cloudflareRanges sind die Adressbereiche von Cloudflare
// (https://www.cloudflare.com/ips-v4 und ips-v6, Stand Oktober 2026).
var cloudflareRanges = func() []netip.Prefix {
	var list []netip.Prefix
	for _, s := range []string{
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
		"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
		"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
		"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
		"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
		"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
	} {
		list = append(list, netip.MustParsePrefix(s))
	}
	return list
}()

func isCloudflare(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	for _, p := range cloudflareRanges {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// forwardedIP ermittelt die echte Client-IP hinter NGINX und Cloudflare.
//
//   - X-Real-IP gilt nur, wenn die Anfrage von NGINX auf demselben Rechner kommt:
//     über Loopback oder über den Unix-Socket (Socket-Aktivierung unter NexoraPanel,
//     nur für NGINX beschreibbar).
//   - Ist das ein Cloudflare-Server, steht der eigentliche Besucher in
//     CF-Connecting-IP. Dem Header wird nur dann geglaubt – wer an Cloudflare
//     vorbei direkt anfragt, kann ihn sonst beliebig fälschen.
func forwardedIP(r *http.Request) net.IP {
	if !isLoopback(r.RemoteAddr) && !viaUnixSocket(r) {
		return nil
	}
	ip := net.ParseIP(r.Header.Get("X-Real-IP"))
	if ip == nil {
		return nil
	}
	if isCloudflare(ip) {
		if visitor := net.ParseIP(r.Header.Get("CF-Connecting-IP")); visitor != nil {
			return visitor
		}
	}
	return ip
}

// viaUnixSocket: kam die Anfrage über einen Unix-Socket? Der Absender heißt dort
// nicht 127.0.0.1, sondern "@" – erkannt wird es am lokalen Listener.
func viaUnixSocket(r *http.Request) bool {
	addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	return ok && addr.Network() == "unix"
}

// proxyKey merkt im Kontext, dass die Anfrage vom lokalen NGINX kam.
type proxyKey struct{}

// RealIP setzt r.RemoteAddr auf die echte Client-IP und merkt sich, ob die
// Anfrage von NGINX auf demselben Rechner kam (nur dann gilt X-Forwarded-Proto).
func RealIP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Vor dem Überschreiben von RemoteAddr prüfen.
		local := viaUnixSocket(r) || isLoopback(r.RemoteAddr)
		if ip := forwardedIP(r); ip != nil {
			r.RemoteAddr = net.JoinHostPort(ip.String(), "0")
		}
		if local {
			r = r.WithContext(context.WithValue(r.Context(), proxyKey{}, true))
		}
		next.ServeHTTP(w, r)
	})
}

// ClientIP liefert die Adresse des Clients ohne Port.
func ClientIP(r *http.Request) string { return hostOnly(r.RemoteAddr) }

// IsHTTPS meldet, ob der Client über HTTPS kam. X-Forwarded-Proto zählt nur,
// wenn RealIP die Anfrage als vom lokalen NGINX kommend erkannt hat.
func IsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	local, _ := r.Context().Value(proxyKey{}).(bool)
	return local && r.Header.Get("X-Forwarded-Proto") == "https"
}

func isLoopback(addr string) bool {
	ip := net.ParseIP(hostOnly(addr))
	return ip != nil && ip.IsLoopback()
}

func hostOnly(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

// Headers setzt Schutz-Header für alle Antworten. Die Seiten lassen sich
// nirgends einbetten (Klick-Fallen).
func Headers(next http.Handler) http.Handler {
	return headers(next, "DENY", "frame-ancestors 'none'")
}

// HeadersSameOrigin ist wie Headers, erlaubt aber das Einbetten in eigene
// Seiten – etwa für einen PDF-Betrachter im iframe.
func HeadersSameOrigin(next http.Handler) http.Handler {
	return headers(next, "SAMEORIGIN", "frame-ancestors 'self'")
}

func headers(next http.Handler, frameOptions, csp string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Frame-Options", frameOptions)
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		// Adressen können Geheimnisse enthalten (Freigabelinks) – nicht an
		// fremde Seiten weitergeben.
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if IsHTTPS(r) {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}
