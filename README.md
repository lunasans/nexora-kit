# nexora-kit

Gemeinsame Go-Pakete der Nexora-Apps. Sicherheitsrelevanter Code steht hier
einmal statt als Kopie in jeder App.

| Paket | Aufgabe | ersetzt in den Apps |
|---|---|---|
| `password` | Passwörter hashen und prüfen (Argon2id) | `internal/password` |
| `limiter` | Sperre nach Fehlversuchen, pro IP oder Konto | `internal/server/limiter.go` |
| `websec` | Client-IP hinter NGINX/Cloudflare, HTTPS-Erkennung, Schutz-Header | `internal/server/security.go` und die IP-Helfer in `server.go` |

## Umstellen

| bisher | neu |
|---|---|
| `newLoginLimiter()` / `newAccountLimiter()` | `limiter.NewLogin()` / `limiter.NewAccount()` |
| `.allow` / `.fail` / `.reset` | `.Allow` / `.Fail` / `.Reset` |
| `limitKey` | `limiter.Key` |
| `realIP` / `clientIP` / `isHTTPS` | `websec.RealIP` / `websec.ClientIP` / `websec.IsHTTPS` |
| `securityHeaders` | `websec.Headers` (nexoracloud: `websec.HeadersSameOrigin`) |

`websec.RealIP` muss **vor** `websec.Headers` in der Kette stehen. `IsHTTPS` glaubt
`X-Forwarded-Proto` nur vom lokalen NGINX – wie bisher schon in nexora/auth, strenger
als in den übrigen Apps.

## Regeln

- Hierher gehört nur, was mehrere Apps brauchen; Fachliches bleibt in der App.
- Versionen nach SemVer als Git-Tag (`v0.1.0`).

## Prüfen

```
go vet ./...
go test ./...
```
