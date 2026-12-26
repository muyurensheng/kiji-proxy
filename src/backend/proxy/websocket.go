package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"log"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataiku/kiji-proxy/src/backend/providers"
	"github.com/gorilla/websocket"
)

// The CONNECT loop has already hijacked the HTTP connection.
type upgradeWriter struct {
	net.Conn
	reader *bufio.Reader
	header http.Header
}

func (w *upgradeWriter) Header() http.Header { return w.header }
func (w *upgradeWriter) WriteHeader(code int) {
	resp := http.Response{StatusCode: code, ProtoMajor: 1, ProtoMinor: 1, Header: w.header, Close: true, ContentLength: -1}
	_ = resp.Write(w.Conn)
}
func (w *upgradeWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.Conn, bufio.NewReadWriter(w.reader, bufio.NewWriter(w.Conn)), nil
}

// CloseWebSockets stops hijacked connections before the shared detector is closed.
func (tp *TransparentProxy) CloseWebSockets() {
	tp.wsMu.Lock()
	tp.wsClosed = true
	for conn, cancel := range tp.wsSessions {
		cancel()
		conn.Close()
	}
	tp.wsMu.Unlock()
	tp.wsWG.Wait()
}

func (tp *TransparentProxy) handleWebSocket(conn net.Conn, reader *bufio.Reader, r *http.Request, target string) {
	host := strings.ToLower(strings.TrimSuffix(target, ":443"))
	path := r.URL.EscapedPath()
	supported := host == providers.ProviderAPIDomainCodex && path == providers.ProviderSubpathCodexResponses ||
		host == providers.ProviderAPIDomainOpenAI && path == providers.ProviderSubpathOpenAIResp
	if !supported || !websocket.IsWebSocketUpgrade(r) {
		tp.writeErrorResponse(conn, 501, "Unsupported protected upgrade")
		return
	}
	key, err := base64.StdEncoding.DecodeString(r.Header.Get("Sec-WebSocket-Key"))
	if err != nil || len(key) != 16 || r.Method != "GET" || r.Header.Get("Sec-WebSocket-Version") != "13" ||
		!strings.EqualFold(strings.TrimSuffix(r.Host, ":443"), host) || r.ContentLength != 0 || len(r.TransferEncoding) > 0 || reader.Buffered() != 0 {
		tp.writeErrorResponse(conn, 400, "Invalid WebSocket request")
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" && !strings.EqualFold(origin, "https://"+r.Host) {
		tp.writeErrorResponse(conn, 403, "Invalid origin")
		return
	}
	tp.wsMu.Lock()
	if tp.wsClosed {
		tp.wsMu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	tp.wsSessions[conn] = cancel
	tp.wsWG.Add(1)
	tp.wsMu.Unlock()
	defer func() {
		cancel()
		tp.wsMu.Lock()
		delete(tp.wsSessions, conn)
		tp.wsMu.Unlock()
		tp.wsWG.Done()
	}()
	profile, err := tp.handler.profileFromRequest(r)
	if err != nil || tp.handler.maskingService == nil {
		tp.writeErrorResponse(conn, 400, "Masking unavailable")
		return
	}
	headers := r.Header.Clone()
	for _, line := range r.Header.Values("Connection") {
		for name := range strings.SplitSeq(line, ",") {
			headers.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range hopByHopHeaders {
		headers.Del(name)
	}
	for _, name := range []string{ProfileHeader, "Sec-WebSocket-Key", "Sec-WebSocket-Version", "Sec-WebSocket-Protocol", "Sec-WebSocket-Extensions"} {
		headers.Del(name)
	}
	transport := tp.client.Transport.(*http.Transport)
	dialer := websocket.Dialer{HandshakeTimeout: 15 * time.Second, NetDialContext: transport.DialContext, TLSClientConfig: transport.TLSClientConfig, Subprotocols: websocket.Subprotocols(r)}
	endpoint := url.URL{Scheme: "wss", Host: host, Path: path, RawQuery: r.URL.RawQuery}
	upstream, resp, err := dialer.DialContext(ctx, endpoint.String(), headers)
	if err != nil {
		code := http.StatusBadGateway
		if resp != nil {
			resp.Body.Close()
			if resp.StatusCode >= 400 {
				code = resp.StatusCode
			}
		}
		tp.writeErrorResponse(conn, code, "WebSocket upstream unavailable")
		return
	}
	defer upstream.Close()
	reply := make(http.Header)
	if protocol := upstream.Subprotocol(); protocol != "" {
		if !slices.Contains(dialer.Subprotocols, protocol) {
			tp.writeErrorResponse(conn, 502, "Unexpected subprotocol")
			return
		}
		reply.Set("Sec-WebSocket-Protocol", protocol)
	}
	for _, name := range []string{"X-Codex-Turn-State", "X-Request-Id", "OpenAI-Processing-Ms"} {
		if value := resp.Header.Get(name); value != "" {
			reply.Set(name, value)
		}
	}
	upgrader := websocket.Upgrader{HandshakeTimeout: 10 * time.Second}
	client, err := upgrader.Upgrade(&upgradeWriter{conn, reader, make(http.Header)}, r, reply)
	if err != nil {
		return
	}
	defer client.Close()

	log.Printf("[WebSocket] Protected connection established for %s", host)
	session := &responseSession{service: tp.handler.maskingService, profile: profile}
	done := make(chan int, 2)
	go func() { done <- session.relay(ctx, client, upstream, true) }()
	go func() { done <- session.relay(ctx, upstream, client, false) }()
	code := <-done
	log.Printf("[WebSocket] Closing protected connection for %s (code %d)", host, code)
	cancel()
	for _, peer := range []*websocket.Conn{client, upstream} {
		_ = peer.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, ""), time.Now().Add(time.Second))
		peer.Close()
	}
	<-done
}

func (s *responseSession) relay(ctx context.Context, src, dst *websocket.Conn, outbound bool) int {
	src.SetReadLimit(16 << 20)
	for {
		kind, data, err := src.ReadMessage()
		if err != nil {
			if websocket.IsCloseError(err, 1000, 1001) {
				return websocket.CloseNormalClosure
			}
			return websocket.CloseGoingAway
		}
		if kind != websocket.TextMessage {
			return websocket.CloseUnsupportedData
		}
		if !utf8.Valid(data) {
			return websocket.CloseInvalidFramePayloadData
		}
		frames, err := s.transform(ctx, data, outbound)
		if err != nil {
			return websocket.ClosePolicyViolation
		}
		for _, frame := range frames {
			if dst.SetWriteDeadline(time.Now().Add(15*time.Second)) != nil || dst.WriteMessage(websocket.TextMessage, frame) != nil {
				return websocket.CloseGoingAway
			}
		}
	}
}
