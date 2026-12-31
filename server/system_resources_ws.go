package server

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/gorilla/websocket"
)

const (
	// resourceWSProtocol is the subprotocol the server selects. The console
	// offers it next to the entry with its token (wsBearerPrefix).
	resourceWSProtocol = "artex.resources.v1"

	resourceWSWriteWait  = 5 * time.Second
	resourceWSPingPeriod = 20 * time.Second
	// resourceWSPongWait drops a peer that missed two pings.
	resourceWSPongWait = 45 * time.Second
	// resourceWSReadLimit is ample for {"type":"refresh"}, the only message.
	resourceWSReadLimit = 1 << 10
	// resourceRefreshGap is the shortest time between two samples one connection
	// can ask for. Across connections, resourceMinSampleGap bounds the reads.
	resourceRefreshGap = time.Second
)

// pushDelay is the time until the next frame after snap. The first snapshot
// after a server start has no CPU percentage; the sampler takes the next one
// after resourcePrimeDelay, so that one is not kept back for a whole interval.
func (rs *resourceSampler) pushDelay(snap systemResourcesResponse) time.Duration {
	if snap.CPU != nil && snap.CPU.Percent == nil {
		return resourcePrimeDelay + 100*time.Millisecond
	}
	if rs.pushEvery > 0 {
		return rs.pushEvery
	}
	return resourceSampleInterval
}

// GET /api/system/resources/ws — a WebSocket with CPU, memory, disk, load,
// network and disk I/O of the machine, the limits of the container the server
// runs in, and the Go process itself. It sends the latest snapshot at once and
// then every 5 s, from the sampler's cache. The client may send
// {"type":"refresh"} for a fresh sample; requests that arrive within
// resourceRefreshGap share one answer.
// requireAuth answers 401 without a valid session, and the session is checked
// again before every frame.
func (s *Server) systemResourcesWS(w http.ResponseWriter, r *http.Request) {
	if _, ok := requestPrincipal(r); !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	tok := extractToken(r)
	up := websocket.Upgrader{
		CheckOrigin:  s.websocketOriginOK,
		Subprotocols: []string{resourceWSProtocol},
		Error: func(w http.ResponseWriter, _ *http.Request, status int, _ error) {
			writeErr(w, status, http.StatusText(status))
		},
	}
	conn, err := up.Upgrade(w, r, nil)
	if err != nil {
		return // Upgrade has answered
	}

	// The reader owns every read: it notices a closed or silent peer, answers
	// control frames and passes refresh requests on. gone is closed when it ends.
	refresh, gone := make(chan struct{}, 1), make(chan struct{})
	defer func() {
		_ = conn.Close() // ends the reader
		<-gone
	}()
	go func() {
		defer close(gone)
		conn.SetReadLimit(resourceWSReadLimit)
		alive := func(string) error { return conn.SetReadDeadline(time.Now().Add(resourceWSPongWait)) }
		conn.SetPongHandler(alive)
		_ = alive("")
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			var msg struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(data, &msg) != nil || msg.Type != "refresh" {
				continue
			}
			select {
			case refresh <- struct{}{}:
			default: // one is already waiting
			}
		}
	}()

	bye := func(code int, reason string) {
		_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason), time.Now().Add(time.Second))
	}
	next := time.NewTimer(0) // the first frame goes out at once
	defer next.Stop()
	push := func() bool {
		if !s.sessionOK(s.ctx, tok) {
			bye(websocket.ClosePolicyViolation, "session could not be verified")
			return false
		}
		snap := s.resources.current(s.ctx)
		_ = conn.SetWriteDeadline(time.Now().Add(resourceWSWriteWait))
		if conn.WriteJSON(snap) != nil {
			return false
		}
		next.Reset(s.resources.pushDelay(snap))
		return true
	}

	ping := time.NewTicker(resourceWSPingPeriod)
	defer ping.Stop()
	asked := refresh // nil while a refresh must wait for resourceRefreshGap
	var cooled <-chan time.Time
	for {
		select {
		case <-s.ctx.Done():
			// http.Server.Shutdown does not know about upgraded connections.
			bye(websocket.CloseGoingAway, "server is stopping")
			return
		case <-gone:
			return
		case <-next.C:
			if !push() {
				return
			}
		case <-asked:
			asked, cooled = nil, time.After(resourceRefreshGap)
			s.resources.sample()
			if !push() {
				return
			}
		case <-cooled:
			asked, cooled = refresh, nil
		case <-ping.C:
			if conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(resourceWSWriteWait)) != nil {
				return
			}
		}
	}
}
