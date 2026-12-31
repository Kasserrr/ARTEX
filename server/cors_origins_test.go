package server

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func mustCORSOrigins(t *testing.T, raw string) []string {
	t.Helper()
	origins, err := ParseCORSOrigins(raw)
	if err != nil {
		t.Fatal(err)
	}
	return origins
}

func TestParseCORSOrigins(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in   string
		want []string
	}{
		{"", nil},
		{" , ", nil},
		{"https://console.example.com", []string{"https://console.example.com:443"}},
		{"https://Console.Example.com:443/, https://console.example.com", []string{"https://console.example.com:443"}},
		{"https://a.example:8443,https://a.example", []string{"https://a.example:8443", "https://a.example:443"}},
		{"http://localhost:3000, http://127.0.0.1:8790", []string{"http://localhost:3000", "http://127.0.0.1:8790"}},
		{"https://bücher.example", []string{"https://xn--bcher-kva.example:443"}},
	} {
		got, err := ParseCORSOrigins(tc.in)
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%q: %v, %v, want %v", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{
		"http://a.example", "*", "https://*", "https://*.example.com", "null", "a.example", "//a.example", "ftp://a.example",
		"https://a.example/console", "https://a.example?x=1", "https://a.example?", "https://a.example#x", "https://a.example#",
		"https://user:secret@a.example", "https://[::1]:3000", "https://a.example:", "https://a.example:0",
		"https://a.example:70000", "https://a..example", "https://.example", "https://a.example.", "https://a b.example", "https://",
	} {
		got, err := ParseCORSOrigins("https://ok.example," + bad)
		if err == nil {
			t.Errorf("%q: accepted as %v", bad, got)
			continue
		}
		// Named by position; the value itself stays out of the log.
		if msg := err.Error(); !strings.HasPrefix(msg, "entry 2: ") || strings.Contains(msg, "a.example") || strings.Contains(msg, "secret") {
			t.Errorf("%q: error %q", bad, msg)
		}
	}
}

func TestOriginListed(t *testing.T) {
	t.Parallel()
	s := &Server{}
	WithCORSOrigins(mustCORSOrigins(t, "https://console.example.com,http://localhost:3000"))(s)
	for _, tc := range []struct {
		origins []string
		want    bool
	}{
		{[]string{"https://console.example.com"}, true},
		{[]string{"https://console.example.com:443"}, true},
		{[]string{"HTTPS://Console.Example.COM"}, true},
		{[]string{"http://localhost:3000"}, true},
		{[]string{"http://console.example.com"}, false},
		{[]string{"https://console.example.com:8443"}, false},
		{[]string{"https://console.example.com.evil.example"}, false},
		{[]string{"https://evil-console.example.com"}, false},
		{[]string{"https://console.example.com/"}, false},
		{[]string{"http://localhost:3001"}, false},
		{[]string{"null"}, false},
		{[]string{""}, false},
		{nil, false},
		{[]string{"https://console.example.com", "https://console.example.com"}, false},
		{[]string{"https://evil.example", "https://console.example.com"}, false},
	} {
		r := httptest.NewRequest("GET", "http://api.example.com/api/tasks", nil)
		for _, o := range tc.origins {
			r.Header.Add("Origin", o)
		}
		if got := s.originListed(r); got != tc.want {
			t.Errorf("%q: %v, want %v", tc.origins, got, tc.want)
		}
		if (&Server{}).originListed(r) {
			t.Errorf("%q: listed on a server without a list", tc.origins)
		}
	}
}

// corsHeaders are the headers cors() is responsible for.
func corsHeaders(h http.Header) map[string]string {
	out := map[string]string{}
	for k, v := range h {
		if k == "Vary" || strings.HasPrefix(k, "Access-Control-") {
			out[k] = strings.Join(v, "|")
		}
	}
	return out
}

func corsRequest(h http.Handler, method, target, origin string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// A listed origin gets what a console on another host needs, and never
// Allow-Credentials. Everyone else gets exactly what they got without a list.
func TestCorsListedOrigin(t *testing.T) {
	t.Parallel()
	s := &Server{}
	WithCORSOrigins(mustCORSOrigins(t, "https://console.example.com"))(s)
	reached := false
	h := corsFor(s.originListed, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusTeapot)
	}))
	listed := map[string]string{
		"Vary":                          "Origin",
		"Access-Control-Allow-Origin":   "https://Console.example.com", // as the browser sent it
		"Access-Control-Allow-Methods":  "GET,POST,PUT,PATCH,DELETE,OPTIONS",
		"Access-Control-Allow-Headers":  "Content-Type, Authorization, Last-Event-ID, Range",
		"Access-Control-Expose-Headers": corsListedExposeHeaders,
	}
	preflight := maps.Clone(listed)
	preflight["Access-Control-Max-Age"] = "600"
	own := map[string]string{
		"Vary":                         "Origin",
		"Access-Control-Allow-Origin":  "http://api.example.com",
		"Access-Control-Allow-Methods": "GET,POST,PUT,DELETE,OPTIONS",
		"Access-Control-Allow-Headers": "Content-Type, Authorization, Last-Event-ID",
	}
	for _, tc := range []struct {
		name, method, origin string
		want                 map[string]string
		reached              bool
	}{
		{"listed preflight", "OPTIONS", "https://Console.example.com", preflight, false},
		{"listed request", "GET", "https://Console.example.com", listed, true},
		{"foreign preflight", "OPTIONS", "https://evil.example", map[string]string{"Vary": "Origin"}, true},
		{"foreign request", "GET", "https://evil.example", map[string]string{"Vary": "Origin"}, true},
		{"own preflight", "OPTIONS", "http://api.example.com", own, false},
		{"own request", "GET", "http://api.example.com", own, true},
		{"no origin", "GET", "", map[string]string{}, true},
	} {
		reached = false
		w := corsRequest(h, tc.method, "http://api.example.com/api/tasks", tc.origin)
		if got := corsHeaders(w.Header()); !maps.Equal(got, tc.want) {
			t.Errorf("%s: headers %v, want %v", tc.name, got, tc.want)
		}
		if reached != tc.reached || (w.Code == http.StatusNoContent) == tc.reached {
			t.Errorf("%s: reached=%v status %d", tc.name, reached, w.Code)
		}
	}
}

// Without ARTEX_CORS_ORIGINS nothing changes.
func TestCorsDefaultUnchanged(t *testing.T) {
	t.Parallel()
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
	base := cors(next)
	empty := &Server{}
	WithCORSOrigins(nil)(empty)
	for name, h := range map[string]http.Handler{
		"no list":    corsFor((&Server{}).originListed, next),
		"empty list": corsFor(empty.originListed, next),
	} {
		for _, method := range []string{"OPTIONS", "GET", "PATCH"} {
			for _, origin := range []string{"http://example.com", "http://EXAMPLE.com:80", "https://evil.example", "http://localhost:3000", "null", ""} {
				for _, target := range []string{"http://example.com/api/tasks", "http://localhost:8787/api/tasks"} {
					want, got := corsRequest(base, method, target, origin), corsRequest(h, method, target, origin)
					if got.Code != want.Code || !maps.Equal(corsHeaders(got.Header()), corsHeaders(want.Header())) {
						t.Errorf("%s: %s %s from %q: %d %v, want %d %v", name, method, target, origin, got.Code, got.Header(), want.Code, want.Header())
					}
				}
			}
		}
	}
}

// The production chain: a preflight carries no token, and the console on the
// other origin must be able to read a 401.
func TestCorsListedOriginThroughHandler(t *testing.T) {
	t.Parallel()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), ctx: t.Context()}
	WithCORSOrigins(mustCORSOrigins(t, "https://console.example.com"))(s)
	h := s.Handler()
	const origin, tasks = "https://console.example.com", "http://api.example.com/api/tasks"
	if w := corsRequest(h, "OPTIONS", tasks, origin); w.Code != http.StatusNoContent || w.Header().Get("Access-Control-Allow-Origin") != origin {
		t.Errorf("preflight: %d %v", w.Code, w.Header())
	}
	if w := corsRequest(h, "GET", tasks, origin); w.Code != http.StatusUnauthorized || w.Header().Get("Access-Control-Allow-Origin") != origin {
		t.Errorf("GET without a token: %d %v", w.Code, w.Header())
	}
	if w := corsRequest(h, "OPTIONS", tasks, "https://evil.example"); w.Code != http.StatusUnauthorized || w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("foreign preflight: %d %v", w.Code, w.Header())
	}
}

func TestApiOnly(t *testing.T) {
	t.Parallel()
	for _, on := range []bool{false, true} {
		s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), ctx: t.Context()}
		WithAPIOnly(on)(s)
		h := s.Handler()
		for _, path := range []string{"/", "/dashboard/", "/login"} {
			w := corsRequest(h, "GET", path, "")
			// Only the console route sets Permissions-Policy, with or without an embedded UI.
			if console := w.Header().Get("Permissions-Policy") != ""; console == on {
				t.Errorf("apiOnly=%v %s: console route reached = %v", on, path, console)
			}
			if on && (w.Code != http.StatusNotFound || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") ||
				w.Header().Get("X-Content-Type-Options") != "nosniff") {
				t.Errorf("apiOnly %s: %d %v", path, w.Code, w.Header())
			}
		}
		if w := corsRequest(h, "GET", "/api/health", ""); w.Code != http.StatusOK {
			t.Errorf("apiOnly=%v /api/health: %d", on, w.Code)
		}
	}
}
