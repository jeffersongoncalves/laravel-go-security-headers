// Package securityheaders adds baseline security headers to Laravel for Go
// responses: a strict Content Security Policy with a per-request nonce, HSTS
// over HTTPS, and the usual hardening headers.
//
// Installing the package appends [Middleware] to the web middleware group.
package securityheaders

import (
	"crypto/rand"
	"fmt"
	"slices"
	"strings"

	laravel "go.laravel.com"
	"go.laravel.com/vite"
	"go.laravel.com/web"
)

// Header is one static response header.
type Header struct {
	Name, Value string
}

// Directive is one CSP directive. Empty Sources emits it bare (such as
// upgrade-insecure-requests). "{nonce}" in Sources becomes the request's nonce.
type Directive struct {
	Name, Sources string
}

// CSP holds the Content Security Policy settings.
type CSP struct {
	Enabled bool
	// ReportOnly emits Content-Security-Policy-Report-Only instead of the enforcing header.
	ReportOnly bool
	ReportURI  string
	ReportTo   string
	Directives []Directive
}

// HSTS holds the Strict-Transport-Security settings. It's only sent over HTTPS.
type HSTS struct {
	Enabled           bool
	MaxAge            int
	IncludeSubdomains bool
	// Preload is near-irreversible once submitted to hstspreload.org: keep it
	// off unless every subdomain serves TLS.
	Preload bool
	// ExcludeEnvironments lists APP_ENV values where HSTS is never sent.
	ExcludeEnvironments []string
}

// Config holds the package settings.
type Config struct {
	Headers []Header
	CSP     CSP
	HSTS    HSTS
}

// DefaultConfig returns the strict, first-party-only defaults.
func DefaultConfig() Config {
	return Config{
		Headers: []Header{
			{"X-Content-Type-Options", "nosniff"},
			{"X-Frame-Options", "SAMEORIGIN"},
			{"Referrer-Policy", "strict-origin-when-cross-origin"},
			{"Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()"},
			{"Cross-Origin-Opener-Policy", "same-origin-allow-popups"},
			{"X-Permitted-Cross-Domain-Policies", "none"},
		},
		CSP: CSP{
			Enabled: true,
			Directives: []Directive{
				{"default-src", "'self'"},
				{"script-src", "'self'"},
				{"style-src", "'self'"},
				{"img-src", "'self' data:"},
				{"object-src", "'none'"},
				{"base-uri", "'self'"},
				{"form-action", "'self'"},
				{"frame-ancestors", "'self'"},
			},
		},
		HSTS: HSTS{
			Enabled:             true,
			MaxAge:              31536000,
			IncludeSubdomains:   true,
			ExcludeEnvironments: []string{"local"},
		},
	}
}

// clean strips CR/LF so a config value can't split the response headers.
func clean(value string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(value)
}

// ContentSecurityPolicy returns the CSP header value, or "" when disabled or empty.
func ContentSecurityPolicy(csp CSP, nonce string) string {
	if !csp.Enabled {
		return ""
	}
	var directives []string
	for _, d := range csp.Directives {
		sources := strings.TrimSpace(d.Sources)
		if sources == "" {
			directives = append(directives, clean(d.Name))
			continue
		}
		if nonce != "" {
			sources = strings.ReplaceAll(sources, "{nonce}", nonce)
		}
		directives = append(directives, clean(d.Name+" "+sources))
	}
	for _, report := range []Directive{{"report-uri", csp.ReportURI}, {"report-to", csp.ReportTo}} {
		if report.Sources != "" {
			directives = append(directives, report.Name+" "+clean(report.Sources))
		}
	}
	return strings.Join(directives, "; ")
}

// StrictTransportSecurity returns the HSTS header value, or "" off HTTPS, in
// excluded environments, or when disabled.
func StrictTransportSecurity(hsts HSTS, secure bool, environment string) string {
	if !hsts.Enabled || !secure || slices.Contains(hsts.ExcludeEnvironments, environment) {
		return ""
	}
	value := fmt.Sprintf("max-age=%d", hsts.MaxAge)
	if hsts.IncludeSubdomains {
		value += "; includeSubDomains"
	}
	if hsts.Preload {
		value += "; preload"
	}
	return value
}

// Middleware stamps the configured headers on every response it wraps.
type Middleware struct {
	config      *Config
	environment string
}

// NewMiddleware returns the middleware for cfg in the given APP_ENV, for
// stacks the package doesn't install itself.
func NewMiddleware(cfg Config, environment string) Middleware {
	return Middleware{config: &cfg, environment: environment}
}

// Handle runs next with a fresh CSP nonce, then sets the headers.
func (m Middleware) Handle(r *web.Request, next web.Next) *web.Response {
	// Fresh nonce per request: Vite tags and the cspNonce template function carry the same value.
	nonce := rand.Text()
	secure := r.IsSecure()
	res := next(r.WithContext(vite.WithCSPNonce(r.Context(), nonce)))

	for _, header := range m.config.Headers {
		res.Header.Set(header.Name, clean(header.Value))
	}
	if csp := ContentSecurityPolicy(m.config.CSP, nonce); csp != "" {
		name := "Content-Security-Policy"
		if m.config.CSP.ReportOnly {
			name = "Content-Security-Policy-Report-Only"
		}
		res.Header.Set(name, csp)
	}
	if hsts := StrictTransportSecurity(m.config.HSTS, secure, m.environment); hsts != "" {
		res.Header.Set("Strict-Transport-Security", hsts)
	}
	return res
}

// Package installs the middleware on the web group.
type Package struct {
	configure []func(cfg *Config)
}

// New returns the package. Each configure function changes the defaults:
//
//	securityheaders.New(func(cfg *securityheaders.Config) {
//		cfg.CSP.ReportOnly = true
//	})
func New(configure ...func(cfg *Config)) *Package {
	return &Package{configure: configure}
}

// Register appends [Middleware] to the web middleware group.
func (p *Package) Register(app *laravel.Registrar) error {
	cfg := DefaultConfig()
	for _, configure := range p.configure {
		configure(&cfg)
	}
	middleware := NewMiddleware(cfg, string(app.Config().App.Env))
	app.Middleware(func(m *laravel.Middleware) {
		m.Web.Append(middleware)
	})
	return nil
}
