package client

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// agent#62 / api#359: a heartbeat with a body carries the negotiated TLS
// once one is known, and omits it before that.

func heartbeatBody(t *testing.T, c *Client) {
	t.Helper()
	if _, err := c.Heartbeat(t.Context(), "11111111-1111-1111-1111-111111111111", "secret", &HeartbeatReport{Status: "active"}); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
}

func TestHeartbeat_CarriesTransportWhenKnown(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = map[string]any{}
		_ = json.Unmarshal(b, &got)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"ok","next_heartbeat_seconds":30}`)
	}))
	defer srv.Close()

	var current *HeartbeatTransport
	c := New(srv.URL).WithTransportReport(func() *HeartbeatTransport { return current })

	heartbeatBody(t, c)
	if _, ok := got["transport"]; ok {
		t.Fatalf("transport sent before any was recorded: %v", got)
	}

	current = &HeartbeatTransport{TLSVersion: "1.3", KeyExchange: "X25519MLKEM768"}
	heartbeatBody(t, c)
	tr, ok := got["transport"].(map[string]any)
	if !ok || tr["tls_version"] != "1.3" || tr["key_exchange"] != "X25519MLKEM768" {
		t.Fatalf("transport = %v; want 1.3 X25519MLKEM768", got["transport"])
	}
	if got["status"] != "active" {
		t.Fatalf("the rest of the report was lost: %v", got)
	}
}
