![Laravel Go Security Headers](banners/laravel-go-security-headers.png)

# Laravel Go Security Headers

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-security-headers?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-security-headers/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-security-headers/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-security-headers/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-security-headers?style=flat-square)](LICENSE.md)

Baseline security headers for [Laravel for Go](https://laravel.com/go): a strict **Content Security Policy** with a per-request **nonce**, **HSTS** over HTTPS, and the usual hardening headers.

Go port of [jeffersongoncalves/laravel-security-headers](https://github.com/jeffersongoncalves/laravel-security-headers).

> Laravel for Go is in beta (0.x). This package follows it and may break with it until 1.0.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-security-headers
```

Install the package in `bootstrap/app.go`. It appends its middleware to the `web` group:

```go
import securityheaders "github.com/jeffersongoncalves/laravel-go-security-headers"

laravel.Options{
	Packages: []laravel.Package{securityheaders.New()},
}
```

To use it elsewhere, build it yourself with `securityheaders.NewMiddleware(securityheaders.DefaultConfig(), env)` and add it to any stack or route.

## Defaults

| Header | Value |
|---|---|
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `SAMEORIGIN` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()` |
| `Cross-Origin-Opener-Policy` | `same-origin-allow-popups` |
| `X-Permitted-Cross-Domain-Policies` | `none` |
| `Content-Security-Policy` | `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'` |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` — HTTPS only, never when `APP_ENV=local` |

The default CSP is strict and first-party only, so it's a real XSS backstop. Laravel's own `middleware.SecurityHeaders` (global) already sets the first two; this package sets them again on web responses, plus everything else.

## Configuration

```go
securityheaders.New(func(cfg *securityheaders.Config) {
	// Inline scripts with a per-request nonce.
	cfg.CSP.Directives = slices.DeleteFunc(cfg.CSP.Directives, func(d securityheaders.Directive) bool { return d.Name == "script-src" })
	cfg.CSP.Directives = append(cfg.CSP.Directives, securityheaders.Directive{Name: "script-src", Sources: "'self' 'nonce-{nonce}'"})

	// Collect violations without enforcing.
	cfg.CSP.ReportOnly = true
	cfg.CSP.ReportURI = "https://example.com/csp-report"

	// Skip a static header.
	cfg.Headers = slices.DeleteFunc(cfg.Headers, func(h securityheaders.Header) bool { return h.Name == "X-Frame-Options" })
})
```

`{nonce}` is replaced with a fresh value on every request. The same value goes to `vite.WithCSPNonce`, so Vite tags carry it and templates read it with `cspNonce`:

```html
<script nonce="{{ cspNonce }}">/* ... */</script>
```

A directive with empty `Sources` is emitted bare (e.g. `{Name: "upgrade-insecure-requests"}`). CR/LF are stripped from every value, so a config value can't split the response headers.

`HSTS.Preload` defaults to `false`: submitting to hstspreload.org is a near-irreversible commitment for the apex and every subdomain.

## Testing

```bash
go test ./...
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
