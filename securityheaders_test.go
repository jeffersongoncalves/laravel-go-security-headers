package securityheaders_test

import (
	"net/http/httptest"
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/vite"
	"go.laravel.com/web"

	securityheaders "github.com/jeffersongoncalves/laravel-go-security-headers"
)

func newApp(t *testing.T, configure func(cfg *securityheaders.Config)) *laraveltest.Client {
	t.Helper()
	return laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{securityheaders.New(configure)},
		Routes: laravel.Routes{Web: func(route *routing.Router, _ *config.Config) {
			route.Get("/", func(r *web.Request) *web.Response { return web.Text("home") })
			route.Get("/nonce", func(r *web.Request) *web.Response { return web.Text(vite.CSPNonce(r.Context())) })
		}},
	}, laraveltest.Env(map[string]string{"APP_ENV": "production", "APP_URL": "https://example.com"}))
}

func TestDefaultStrictPolicy(t *testing.T) {
	want := "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
		"object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'"
	if got := securityheaders.ContentSecurityPolicy(securityheaders.DefaultConfig().CSP, ""); got != want {
		t.Errorf("CSP = %q\nwant  %q", got, want)
	}
}

func TestNonceReportingAndBareDirectives(t *testing.T) {
	csp := securityheaders.CSP{
		Enabled:   true,
		ReportURI: "https://r.example/csp\r\nX-Evil: 1",
		ReportTo:  "csp",
		Directives: []securityheaders.Directive{
			{Name: "script-src", Sources: "'self' 'nonce-{nonce}'"},
			{Name: "upgrade-insecure-requests"},
		},
	}
	want := "script-src 'self' 'nonce-abc'; upgrade-insecure-requests; report-uri https://r.example/cspX-Evil: 1; report-to csp"
	if got := securityheaders.ContentSecurityPolicy(csp, "abc"); got != want {
		t.Errorf("CSP = %q\nwant  %q", got, want)
	}
	csp.Enabled = false
	if got := securityheaders.ContentSecurityPolicy(csp, ""); got != "" {
		t.Errorf("disabled CSP = %q", got)
	}
}

func TestHSTSOnlyOverHTTPSOutsideExcludedEnvironments(t *testing.T) {
	hsts := securityheaders.DefaultConfig().HSTS
	hsts.Preload = true
	if got := securityheaders.StrictTransportSecurity(hsts, true, "production"); got != "max-age=31536000; includeSubDomains; preload" {
		t.Errorf("HSTS = %q", got)
	}
	if securityheaders.StrictTransportSecurity(hsts, false, "production") != "" || securityheaders.StrictTransportSecurity(hsts, true, "local") != "" {
		t.Error("no HSTS over plain HTTP or in local")
	}
}

func TestMiddlewareStampsWebResponses(t *testing.T) {
	client := newApp(t, func(cfg *securityheaders.Config) {
		cfg.CSP.Directives = append(cfg.CSP.Directives, securityheaders.Directive{Name: "script-src", Sources: "'nonce-{nonce}'"})
	})

	res := client.Do(httptest.NewRequest("GET", "https://example.com/", nil)).
		AssertOK().
		AssertHeader("Referrer-Policy", "strict-origin-when-cross-origin").
		AssertHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	csp := res.Header.Get("Content-Security-Policy")
	if !strings.HasPrefix(csp, "default-src 'self'") || !strings.Contains(csp, "'nonce-") || strings.Contains(csp, "{nonce}") {
		t.Errorf("CSP = %q", csp)
	}

	client.Get("/").AssertOK().AssertHeaderMissing("Strict-Transport-Security")
}

func TestHeaderNonceMatchesTheViewNonce(t *testing.T) {
	client := newApp(t, func(cfg *securityheaders.Config) {
		cfg.CSP.Directives = []securityheaders.Directive{{Name: "script-src", Sources: "'nonce-{nonce}'"}}
		cfg.CSP.ReportOnly = true
	})

	res := client.Get("/nonce").AssertOK()
	if res.Body == "" {
		t.Fatal("the handler saw no nonce")
	}
	res.AssertHeader("Content-Security-Policy-Report-Only", "script-src 'nonce-"+res.Body+"'").
		AssertHeaderMissing("Content-Security-Policy")
}
