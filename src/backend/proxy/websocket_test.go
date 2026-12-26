package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dataiku/kiji-proxy/src/backend/pii"
	detectors "github.com/dataiku/kiji-proxy/src/backend/pii/detectors"
	"github.com/gorilla/websocket"
)

func TestWebSocketCONNECT(t *testing.T) {
	dir := t.TempDir()
	ca, err := NewCertManager(filepath.Join(dir, "ca.pem"), filepath.Join(dir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	h := newTestHandler(t, &mockDetector{}, nil)
	detector, err := detectors.NewRegexDetector([]detectors.RegexPattern{{Name: "EMAIL", Pattern: "alice@example[.]com"}})
	if err != nil {
		t.Fatal(err)
	}
	h.maskingService = pii.NewMaskingService(&mockDetectorProvider{detector}, pii.NewGeneratorService(), h.piiMapping)
	if _, err = h.piiMapping.AddMapping(t.Context(), "alice@example.com", "dummy@example.invalid", "EMAIL", 1); err != nil {
		t.Fatal(err)
	}
	tp := NewTransparentProxy(newTestRouter(), ca, h, h.config)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test" || r.Header.Values(ProfileHeader) != nil || r.URL.RawQuery != "v=1" {
			t.Error("incorrect upstream headers or query")
		}
		u := websocket.Upgrader{Subprotocols: []string{"responses"}}
		ws, err := u.Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer ws.Close()
		ws.SetReadDeadline(time.Now().Add(8 * time.Second))
		for turn := 0; turn < 2; turn++ {
			_, raw, err := ws.ReadMessage()
			if err != nil {
				t.Error(err)
				return
			}
			if strings.Contains(string(raw), "alice@example.com") || !strings.Contains(string(raw), "dummy@example.invalid") {
				t.Errorf("unexpected upstream payload: %s", raw)
				return
			}
			for _, event := range []string{
				`{"type":"response.output_text.delta","delta":"dummy@"}`,
				`{"type":"response.output_text.delta","delta":"example.invalid"}`,
				`{"type":"response.completed","response":{"id":"resp_1","output":[{"text":"dummy@example.invalid"}]}}`,
			} {
				if err := ws.WriteMessage(websocket.TextMessage, []byte(event)); err != nil {
					t.Error(err)
					return
				}
			}
		}
		if _, _, err := ws.ReadMessage(); err == nil {
			t.Error("unsupported payload reached upstream")
		}
	}))
	defer upstream.Close()
	transport := tp.client.Transport.(*http.Transport)
	transport.TLSClientConfig = upstream.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	transport.TLSClientConfig.ServerName = "example.com"
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
	}
	proxy := httptest.NewServer(tp)
	defer proxy.Close()
	defer tp.CloseWebSockets()
	proxyURL, _ := url.Parse(proxy.URL)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.GetCACert())
	d := websocket.Dialer{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: roots}, HandshakeTimeout: 5 * time.Second, Subprotocols: []string{"responses"}}
	for _, endpoint := range []string{"wss://chatgpt.com/backend-api/codex/responses?v=1", "wss://api.openai.com/v1/responses?v=1"} {
		ws, resp, err := d.Dial(endpoint, http.Header{"Authorization": {"Bearer test"}, ProfileHeader: {""}})
		if err != nil {
			t.Fatalf("%s: %v (%v)", endpoint, err, resp)
		}
		defer ws.Close()
		if ws.Subprotocol() != "responses" {
			t.Fatal("missing subprotocol")
		}
		ws.SetReadDeadline(time.Now().Add(6 * time.Second))
		for _, event := range []string{
			`{"type":"response.create","model":"gpt-test","input":[{"role":"user","content":[{"type":"input_text","text":"alice@example.com"}]}]}`,
			`{"type":"response.create","previous_response_id":"resp_1","input":[{"type":"function_call_output","call_id":"call_1","output":"alice@example.com"}]}`,
		} {
			if err := ws.WriteMessage(websocket.TextMessage, []byte(event)); err != nil {
				t.Fatal(err)
			}
			var text string
			for i := 0; i < 2; i++ {
				var delta struct{ Delta string }
				if err := ws.ReadJSON(&delta); err != nil {
					t.Fatal(err)
				}
				text += delta.Delta
			}
			_, final, err := ws.ReadMessage()
			if err != nil || text != "alice@example.com" || !strings.Contains(string(final), "alice@example.com") {
				t.Fatalf("failed to restore: %q %s %v", text, final, err)
			}
		}
		if err := ws.WriteMessage(websocket.BinaryMessage, []byte("unsupported")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ws.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseUnsupportedData) {
			t.Fatalf("expected binary rejection: %v", err)
		}
	}
}

type failedWSDetector struct{ mockDetector }

func (*failedWSDetector) Detect(context.Context, detectors.DetectorInput) (detectors.DetectorOutput, error) {
	return detectors.DetectorOutput{}, errors.New("detector failed")
}

func TestWebSocketFailClosed(t *testing.T) {
	detector := detectors.NewCompositeDetector(&mockDetector{}, &failedWSDetector{})
	s := responseSession{service: pii.NewMaskingService(&mockDetectorProvider{detector}, pii.NewGeneratorService(), nil)}
	for _, input := range []string{`invalid`, `{"type":"unknown"}`, `{"type":"response.create","input":"secret"}`, `{"type":"response.create","input":[{"image_url":"secret"}]}`} {
		if frames, err := s.transform(t.Context(), []byte(input), true); err == nil || len(frames) > 0 {
			t.Fatalf("forwarded %s", input)
		}
	}
}

func TestWebSocketPlainPassthrough(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := websocket.Upgrader{}
		ws, err := u.Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer ws.Close()
		ws.SetReadDeadline(time.Now().Add(4 * time.Second))
		kind, data, err := ws.ReadMessage()
		if err != nil {
			t.Error(err)
			return
		}
		if err := ws.WriteMessage(kind, data); err != nil {
			t.Error(err)
		}
	}))
	defer up.Close()
	tp := NewTransparentProxy(newTestRouter(), nil, nil, nil)
	tp.SetEnabledFunc(func() bool { return false })
	proxy := httptest.NewServer(tp)
	defer proxy.Close()
	conn, err := net.DialTimeout("tcp", proxy.Listener.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	req, err := http.NewRequest("GET", up.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header = http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}, "Sec-WebSocket-Key": {"dGhlIHNhbXBsZSBub25jZQ=="}, "Sec-WebSocket-Version": {"13"}}
	if err := req.WriteProxy(conn); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 101 {
		t.Fatal(resp.Status)
	}
	// A masked text frame containing "ok".
	if _, err = conn.Write([]byte{0x81, 0x82, 1, 2, 3, 4, 'o' ^ 1, 'k' ^ 2}); err != nil {
		t.Fatal(err)
	}
	var reply [4]byte
	if _, err = io.ReadFull(reader, reply[:]); err != nil || reply != [4]byte{0x81, 2, 'o', 'k'} {
		t.Fatalf("echo: %x %v", reply, err)
	}
}

func TestCONNECTTunnelsOtherHosts(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	h := newTestHandler(t, &mockDetector{}, nil)
	proxy := httptest.NewServer(NewTransparentProxy(newTestRouter(), nil, h, h.config))
	defer proxy.Close()
	proxyURL, _ := url.Parse(proxy.URL)
	// The client trusts only the upstream certificate, so interception would fail.
	client := upstream.Client()
	client.Timeout = 5 * time.Second
	client.Transport.(*http.Transport).Proxy = http.ProxyURL(proxyURL)
	req, err := http.NewRequest(http.MethodGet, upstream.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatal(resp.Status)
	}
}

type extraDetectorProvider struct{ detector detectors.Detector }

func (p extraDetectorProvider) GetDetectorWith(extra ...detectors.Detector) (detectors.Detector, error) {
	return detectors.NewCompositeDetector(append([]detectors.Detector{p.detector}, extra...)...), nil
}

func TestWebSocketCustomToolRoundTrip(t *testing.T) {
	const secret = `Demo"Test7788`
	detector, err := detectors.NewRegexDetector([]detectors.RegexPattern{
		{Name: "PASSWORD", Pattern: `password is (?P<pii>\S+)`},
		{Name: "PASSWORD", Pattern: `Test7788`}, // Like the model, it finds only part of the bare value.
	})
	if err != nil {
		t.Fatal(err)
	}
	s := responseSession{service: pii.NewMaskingService(extraDetectorProvider{detector}, pii.NewGeneratorService(), nil)}
	send := func(event map[string]any, outbound bool) string {
		t.Helper()
		data, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		frames, err := s.transform(t.Context(), data, outbound)
		if err != nil {
			t.Fatal(err)
		}
		return string(bytes.Join(frames, nil))
	}
	send(map[string]any{"type": "response.create", "input": "password is " + secret}, true)
	if len(s.pairs) != 1 {
		t.Fatalf("got %d pairs", len(s.pairs))
	}
	var token string
	for token = range s.pairs {
	}
	call := map[string]any{"type": "custom_tool_call", "name": "exec", "input": "echo " + token}
	quoted, _ := json.Marshal("echo " + secret)
	for _, event := range []map[string]any{
		{"type": "response.custom_tool_call_input.delta", "delta": "echo " + token},
		{"type": "response.custom_tool_call_input.done", "input": "echo " + token},
		{"type": "response.output_item.done", "item": call},
		{"type": "response.completed", "response": map[string]any{"id": "resp_1", "output": []any{call}}},
	} {
		if got := send(event, false); !strings.Contains(got, string(quoted)) || strings.Contains(got, token) {
			t.Errorf("%s was not restored: %s", event["type"], got)
		}
	}
	// The tool prints the bare value, without the field name.
	got := send(map[string]any{"type": "response.create", "previous_response_id": "resp_1", "input": []any{
		map[string]any{"type": "custom_tool_call_output", "call_id": "call_1", "output": secret + "\n"},
	}}, true)
	if strings.Contains(got, "Demo") || strings.Contains(got, "Test7788") || !strings.Contains(got, token) {
		t.Errorf("bare value reached upstream: %s", got)
	}
}
