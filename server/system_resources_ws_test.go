package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/Autumn-27/artex/server/perm"
)

const resourceWSPath = "/api/system/resources/ws"

// resourceWSServer is the production handler chain on a real listener. The
// sampler counts its reads and pushes on a short interval.
type resourceWSServer struct {
	*Server
	http     *httptest.Server
	token    string
	stop     context.CancelFunc
	handlers sync.WaitGroup // running requests; an upgraded one runs until its socket ends
	samples  atomic.Int32
}

func newResourceWSServer(t *testing.T, pushEvery time.Duration, opts ...func(*resourceWSServer)) *resourceWSServer {
	t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	rs := &resourceWSServer{Server: &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), ctx: ctx}, stop: stop}
	rs.resources.pushEvery = pushEvery
	rs.resources.collect = func() hostSample {
		rs.samples.Add(1)
		return hostSample{supported: true}
	}
	for _, o := range opts {
		o(rs)
	}
	tok, err := signJWT(rs.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	rs.token = tok
	h := rs.Handler()
	rs.http = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rs.handlers.Add(1)
		defer rs.handlers.Done()
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		stop()
		rs.http.Close()
		rs.waitHandlers(t)
	})
	return rs
}

// waitHandlers fails when a handler is still running. The handler waits for its
// reader, so its return means that the connection left no goroutine behind.
func (rs *resourceWSServer) waitHandlers(t *testing.T) {
	t.Helper()
	done := make(chan struct{})
	go func() { rs.handlers.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the WebSocket handler is still running")
	}
}

func (rs *resourceWSServer) dial(h http.Header) (*websocket.Conn, *http.Response, error) {
	d := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	return d.Dial("ws"+strings.TrimPrefix(rs.http.URL, "http")+resourceWSPath, h)
}

// browserHeaders is what the console's `new WebSocket(url, protocols)` sends.
func (rs *resourceWSServer) browserHeaders() http.Header {
	return http.Header{
		"Origin":                 {rs.http.URL},
		"Sec-Websocket-Protocol": {resourceWSProtocol + ", " + wsBearerPrefix + rs.token},
	}
}

func (rs *resourceWSServer) connect(t *testing.T) *websocket.Conn {
	t.Helper()
	c, _, err := rs.dial(rs.browserHeaders())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func readResourceFrame(t *testing.T, c *websocket.Conn) systemResourcesResponse {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	typ, b, err := c.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	var out systemResourcesResponse
	if typ != websocket.TextMessage || json.Unmarshal(b, &out) != nil {
		t.Fatalf("frame type %d: %s", typ, b)
	}
	return out
}

// The upgrade needs a live session (401) and the console's own origin (403).
func TestSystemResourcesWSUpgradeAccess(t *testing.T) {
	t.Parallel()
	rs := newResourceWSServer(t, time.Hour)
	routes := rs.apiRoutes().perms
	if got := routes["GET "+resourceWSPath]; got != perm.Authenticated {
		t.Fatalf("permission = %v, want authenticated", got)
	}
	if _, ok := routes["GET /api/system/resources"]; ok {
		t.Error("the polling endpoint is still registered")
	}
	foreignToken, err := signJWT([]byte("ffffffffffffffffffffffffffffffff"))
	if err != nil {
		t.Fatal(err)
	}
	own := rs.http.URL
	bearer := func(tok string) string { return resourceWSProtocol + ", " + wsBearerPrefix + tok }
	for _, tc := range []struct {
		name string
		h    http.Header
		want int
	}{
		{"no token", http.Header{"Origin": {own}}, 401},
		{"subprotocol without a token", http.Header{"Origin": {own}, "Sec-Websocket-Protocol": {resourceWSProtocol}}, 401},
		{"empty token", http.Header{"Origin": {own}, "Sec-Websocket-Protocol": {bearer("")}}, 401},
		{"token signed with another key", http.Header{"Origin": {own}, "Sec-Websocket-Protocol": {bearer(foreignToken)}}, 401},
		{"cookie only", http.Header{"Origin": {own}, "Cookie": {"artex_token=" + rs.token}}, 401},
		{"bad bearer does not fall back", http.Header{"Authorization": {"Bearer nope"}, "Sec-Websocket-Protocol": {bearer(rs.token)}}, 401},
		{"foreign origin without a token", http.Header{"Origin": {"https://evil.example"}}, 401},

		{"foreign origin", http.Header{"Origin": {"https://evil.example"}, "Sec-Websocket-Protocol": {bearer(rs.token)}}, 403},
		{"foreign origin, bearer header", http.Header{"Origin": {"https://evil.example"}, "Authorization": {"Bearer " + rs.token}}, 403},
		{"other port", http.Header{"Origin": {"http://127.0.0.1:1"}, "Sec-Websocket-Protocol": {bearer(rs.token)}}, 403},
		{"other scheme", http.Header{"Origin": {"https" + strings.TrimPrefix(own, "http")}, "Sec-Websocket-Protocol": {bearer(rs.token)}}, 403},
		{"opaque origin", http.Header{"Origin": {"null"}, "Sec-Websocket-Protocol": {bearer(rs.token)}}, 403},
		{"two origins", http.Header{"Origin": {own, "https://evil.example"}, "Sec-Websocket-Protocol": {bearer(rs.token)}}, 403},

		{"console", http.Header{"Origin": {own}, "Sec-Websocket-Protocol": {bearer(rs.token)}}, 101},
		{"console behind a proxy with Basic auth", http.Header{"Origin": {own}, "Authorization": {"Basic eDp5"}, "Sec-Websocket-Protocol": {bearer(rs.token)}}, 101},
		{"script with a bearer header", http.Header{"Authorization": {"Bearer " + rs.token}}, 101},
	} {
		c, resp, err := rs.dial(tc.h)
		if resp == nil {
			t.Errorf("%s: no response: %v", tc.name, err)
			continue
		}
		if resp.StatusCode != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, resp.StatusCode, tc.want)
		}
		// The token entry must never come back as the selected subprotocol.
		if got := resp.Header.Get("Sec-WebSocket-Protocol"); strings.Contains(got, wsBearerPrefix) {
			t.Errorf("%s: the token was echoed", tc.name)
		}
		if c != nil {
			_ = c.Close()
		}
	}

	// A plain GET is not a polling endpoint, and the token entry is no session there.
	for _, tc := range []struct {
		name, header, value string
		want                int
	}{
		{"bearer", "Authorization", "Bearer " + rs.token, 400},
		{"subprotocol", "Sec-WebSocket-Protocol", bearer(rs.token), 401},
	} {
		r := httptest.NewRequest("GET", resourceWSPath, nil)
		r.Header.Set(tc.header, tc.value)
		w := httptest.NewRecorder()
		rs.Handler().ServeHTTP(w, r)
		if w.Code != tc.want || strings.Contains(w.Body.String(), "sampled_at") {
			t.Errorf("plain GET, %s: status %d body %s, want %d", tc.name, w.Code, w.Body, tc.want)
		}
	}
}

// A console served from an origin in ARTEX_CORS_ORIGINS may open the socket. The
// session is still checked first (401), and every other origin gets 403.
func TestSystemResourcesWSListedOrigin(t *testing.T) {
	t.Parallel()
	rs := newResourceWSServer(t, time.Hour, func(rs *resourceWSServer) {
		rs.corsOrigins = map[string]struct{}{"https://console.example:443": {}}
	})
	bearer := resourceWSProtocol + ", " + wsBearerPrefix + rs.token
	for _, tc := range []struct {
		name string
		h    http.Header
		want int
	}{
		{"listed origin", http.Header{"Origin": {"https://console.example"}, "Sec-Websocket-Protocol": {bearer}}, 101},
		{"own origin", http.Header{"Origin": {rs.http.URL}, "Sec-Websocket-Protocol": {bearer}}, 101},
		{"listed origin without a token", http.Header{"Origin": {"https://console.example"}, "Sec-Websocket-Protocol": {resourceWSProtocol}}, 401},
		{"foreign origin", http.Header{"Origin": {"https://evil.example"}, "Sec-Websocket-Protocol": {bearer}}, 403},
		{"listed host over http", http.Header{"Origin": {"http://console.example"}, "Sec-Websocket-Protocol": {bearer}}, 403},
		{"two origins", http.Header{"Origin": {"https://console.example", "https://evil.example"}, "Sec-Websocket-Protocol": {bearer}}, 403},
	} {
		c, resp, err := rs.dial(tc.h)
		if resp == nil {
			t.Errorf("%s: no response: %v", tc.name, err)
			continue
		}
		if resp.StatusCode != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, resp.StatusCode, tc.want)
		}
		if c != nil {
			_ = c.Close()
		}
	}
}

// wss:// behind a proxy that terminates TLS: the page's origin is https while
// ARTEX sees plain HTTP. Only a trusted proxy may say so.
func TestWebSocketOriginBehindProxy(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, trusted, proto, origin string
		want                         bool
		listed                       string
	}{
		{"trusted proxy", "127.0.0.1/32", "https", "https://console.example", true, ""},
		{"trusted proxy, http page", "127.0.0.1/32", "https", "http://console.example", false, ""},
		{"trusted proxy, foreign page", "127.0.0.1/32", "https", "https://evil.example", false, ""},
		{"proxy that is not trusted", "10.0.0.0/8", "https", "https://console.example", false, ""},
		{"plain http", "", "", "http://console.example", true, ""},
		// A listed origin is compared as text, so it needs no trusted proxy.
		{"listed origin", "", "", "https://ui.example", true, "https://ui.example"},
		{"origin that is not listed", "", "", "https://evil.example", false, "https://ui.example"},
	} {
		s := &Server{}
		if tc.listed != "" {
			WithCORSOrigins(mustCORSOrigins(t, tc.listed))(s)
		}
		if tc.trusted != "" {
			s.trustedProxies = mustTrusted(t, tc.trusted)
		}
		r := httptest.NewRequest("GET", resourceWSPath, nil)
		r.Host, r.RemoteAddr = "console.example", "127.0.0.1:5555"
		r.Header.Set("Origin", tc.origin)
		if tc.proto != "" {
			r.Header.Set("X-Forwarded-Proto", tc.proto)
		}
		if got := s.websocketOriginOK(r); got != tc.want {
			t.Errorf("%s: allowed = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The first frame comes at once with the documented keys and the platform's
// real readers; the console's subprotocol is selected.
func TestSystemResourcesWSInitialSnapshot(t *testing.T) {
	t.Parallel()
	rs := newResourceWSServer(t, time.Hour, func(rs *resourceWSServer) { rs.resources.collect = nil })
	c := rs.connect(t)
	if c.Subprotocol() != resourceWSProtocol {
		t.Errorf("subprotocol = %q", c.Subprotocol())
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, b, err := c.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	var out systemResourcesResponse
	if err := errors.Join(json.Unmarshal(b, &raw), json.Unmarshal(b, &out)); err != nil {
		t.Fatalf("%s: %v", b, err)
	}
	for _, k := range []string{"sampled_at", "age_seconds", "interval_seconds", "platform", "cpu", "load", "memory", "disks", "network", "disk_io", "container", "process", "host_uptime_seconds"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("missing key %q", k)
		}
	}
	if len(raw) != 13 {
		t.Errorf("%d keys, want 13: %s", len(raw), b)
	}
	if out.Platform.OS != runtime.GOOS || out.Platform.Supported != (runtime.GOOS == "linux") {
		t.Errorf("platform = %+v", out.Platform)
	}
	if out.Process.PID != os.Getpid() || out.Process.Goroutines == 0 || out.Process.HeapAllocBytes == 0 || out.Disks == nil {
		t.Errorf("process = %+v disks = %v", out.Process, out.Disks)
	}
	if _, err := time.Parse(time.RFC3339, out.SampledAt); err != nil {
		t.Errorf("sampled_at %q: %v", out.SampledAt, err)
	}
	if runtime.GOOS == "linux" && (out.CPU == nil || out.Memory == nil || out.Memory.TotalBytes == 0 || out.Load == nil) {
		t.Errorf("linux host sections missing: %s", b)
	}
}

func TestSystemResourcesWSPushesPeriodically(t *testing.T) {
	t.Parallel()
	rs := newResourceWSServer(t, 20*time.Millisecond)
	a, b := rs.connect(t), rs.connect(t)
	for range 5 {
		readResourceFrame(t, a)
		readResourceFrame(t, b)
	}
	// Frames come from the sampler's cache: at most its own reads at 0 s and 1 s.
	if n := rs.samples.Load(); n > 2 {
		t.Errorf("%d samples for 10 frames", n)
	}
}

// The default pace is the sampling interval, except while the CPU percentage
// still needs its second sample.
func TestResourceSamplerPushDelay(t *testing.T) {
	t.Parallel()
	rs := &resourceSampler{}
	for _, tc := range []struct {
		name string
		cpu  *resourceCPU
		want time.Duration
	}{
		{"no cpu section", nil, 5 * time.Second},
		{"measured", &resourceCPU{Percent: ptr(1.0)}, 5 * time.Second},
		{"first sample", &resourceCPU{}, 1100 * time.Millisecond},
	} {
		if got := rs.pushDelay(systemResourcesResponse{CPU: tc.cpu}); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A refresh gets a new sample. A flood of them costs one sample and one frame
// per resourceRefreshGap, and other or broken messages are ignored.
func TestSystemResourcesWSRefresh(t *testing.T) {
	t.Parallel()
	rs := newResourceWSServer(t, time.Hour)
	// Without the background loop, every sample counted here has a known cause.
	rs.resources.once.Do(func() {})
	c := rs.connect(t)
	readResourceFrame(t, c)
	if n := rs.samples.Load(); n != 1 {
		t.Fatalf("%d samples after connecting, want 1", n)
	}
	send := func(msg string) {
		t.Helper()
		if err := c.WriteMessage(websocket.TextMessage, []byte(msg)); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(resourceMinSampleGap + 50*time.Millisecond)
	send(`not json`)
	send(`{"type":"other"}`)
	send(`{"type":"refresh"}`)
	readResourceFrame(t, c)
	if n := rs.samples.Load(); n != 2 {
		t.Fatalf("%d samples after a refresh, want 2", n)
	}

	start := time.Now()
	for range 500 {
		send(`{"type":"refresh"}`)
	}
	readResourceFrame(t, c)
	if waited := time.Since(start); waited < resourceRefreshGap/2 {
		t.Errorf("the next refresh was answered after %v", waited)
	}
	if n := rs.samples.Load(); n != 3 {
		t.Errorf("%d samples after a flood, want 3", n)
	}
	// Nothing is left over from the flood beyond the one coalesced request.
	_ = c.SetReadDeadline(time.Now().Add(resourceRefreshGap + 300*time.Millisecond))
	frames := 0
	for {
		if _, _, err := c.ReadMessage(); err != nil {
			break
		}
		frames++
	}
	if frames > 1 {
		t.Errorf("%d more frames after the flood", frames)
	}
}

func TestSystemResourcesWSOversizedMessageCloses(t *testing.T) {
	t.Parallel()
	rs := newResourceWSServer(t, time.Hour)
	c := rs.connect(t)
	readResourceFrame(t, c)
	if err := c.WriteMessage(websocket.TextMessage, make([]byte, resourceWSReadLimit+1)); err != nil {
		t.Fatal(err)
	}
	wantResourceClose(t, c, websocket.CloseMessageTooBig)
	rs.waitHandlers(t)
}

func wantResourceClose(t *testing.T, c *websocket.Conn, code int) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		_, _, err := c.ReadMessage()
		if err == nil {
			continue // a frame sent before the close
		}
		if !websocket.IsCloseError(err, code) {
			t.Fatalf("read error %v, want close code %d", err, code)
		}
		return
	}
}

// The handler and its reader end when the client goes, with or without a close
// handshake.
func TestSystemResourcesWSClientDisconnect(t *testing.T) {
	t.Parallel()
	rs := newResourceWSServer(t, time.Hour)
	for _, polite := range []bool{true, false} {
		c := rs.connect(t)
		readResourceFrame(t, c)
		if polite {
			msg := websocket.FormatCloseMessage(websocket.CloseNormalClosure, "")
			if err := c.WriteControl(websocket.CloseMessage, msg, time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			wantResourceClose(t, c, websocket.CloseNormalClosure)
		} else if err := c.UnderlyingConn().(*net.TCPConn).SetLinger(0); err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		rs.waitHandlers(t)
	}
}

// http.Server.Shutdown leaves upgraded connections alone, so the handler ends
// them itself when the server stops.
func TestSystemResourcesWSServerShutdown(t *testing.T) {
	t.Parallel()
	rs := newResourceWSServer(t, time.Hour)
	c := rs.connect(t)
	readResourceFrame(t, c)
	rs.stop()
	wantResourceClose(t, c, websocket.CloseGoingAway)
	rs.waitHandlers(t)
}

// A session that ends (logout, password change) gets no further frame.
func TestSystemResourcesWSSessionEnds(t *testing.T) {
	t.Parallel()
	rs := newResourceWSServer(t, time.Hour)
	c := rs.connect(t)
	readResourceFrame(t, c)
	rs.pwdVersion.Store(1)
	if err := c.WriteMessage(websocket.TextMessage, []byte(`{"type":"refresh"}`)); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, b, err := c.ReadMessage(); !websocket.IsCloseError(err, websocket.ClosePolicyViolation) {
		t.Fatalf("frame %s, error %v; want close code 1008", b, err)
	}
	rs.waitHandlers(t)
}
