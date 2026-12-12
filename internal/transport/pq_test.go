package transport

import (
	"crypto/tls"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// Tests for post-quantum TLS (skills#125, agent#62) against real TLS
// servers: Go's server offers X25519MLKEM768 by default, and a server
// config can restrict it to classical groups or to TLS 1.2.

// tlsServer starts a TLS server with the given server config changes and
// returns its URL and a CA file that trusts it.
func tlsServer(t *testing.T, configure func(*tls.Config)) (string, string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	srv.TLS = &tls.Config{}
	if configure != nil {
		configure(srv.TLS)
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return srv.URL, caPath
}

func get(t *testing.T, opts Options) error {
	t.Helper()
	hc, err := NewHTTPClient(opts)
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	resp, err := hc.Get(opts.CPEndpoint)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func classicalOnly(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} }

func TestPQ_DefaultNegotiatesHybridAndRecordsIt(t *testing.T) {
	url, ca := tlsServer(t, nil)
	rec := NewRecorder()
	if err := get(t, Options{CPEndpoint: url, CAFile: ca, Recorder: rec}); err != nil {
		t.Fatal(err)
	}
	n := rec.Last()
	if n == nil || n.TLSVersion != "1.3" || n.KeyExchange != "X25519MLKEM768" || !n.PostQuantum() {
		t.Fatalf("recorded = %+v; want 1.3 X25519MLKEM768", n)
	}
	if v := testutil.ToFloat64(tlsInfo.WithLabelValues("1.3", "X25519MLKEM768", "true")); v != 1 {
		t.Fatalf("tls info metric = %v; want 1", v)
	}
}

func TestPQ_DefaultFallsBackToClassicalAndRecordsIt(t *testing.T) {
	url, ca := tlsServer(t, classicalOnly)
	rec := NewRecorder()
	if err := get(t, Options{CPEndpoint: url, CAFile: ca, Recorder: rec}); err != nil {
		t.Fatalf("default mode against a classical server: %v", err)
	}
	if n := rec.Last(); n == nil || n.KeyExchange != "x25519" || n.PostQuantum() {
		t.Fatalf("recorded = %+v; want classical x25519", n)
	}
	if v := testutil.ToFloat64(tlsInfo.WithLabelValues("1.3", "X25519MLKEM768", "true")); v != 0 {
		t.Fatal("the metric still carries the earlier post-quantum labels")
	}
}

func TestPQ_DefaultAcceptsTLS12(t *testing.T) {
	url, ca := tlsServer(t, func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 })
	rec := NewRecorder()
	if err := get(t, Options{CPEndpoint: url, CAFile: ca, Recorder: rec}); err != nil {
		t.Fatalf("default mode against TLS 1.2: %v", err)
	}
	if n := rec.Last(); n == nil || n.TLSVersion != "1.2" || n.PostQuantum() {
		t.Fatalf("recorded = %+v; want 1.2, classical", n)
	}
}

func TestPQ_StrictAcceptsHybrid(t *testing.T) {
	url, ca := tlsServer(t, nil)
	if err := get(t, Options{CPEndpoint: url, CAFile: ca, RequirePQ: true}); err != nil {
		t.Fatalf("strict mode against a post-quantum server: %v", err)
	}
}

func TestPQ_StrictRefusesClassicalAndTLS12(t *testing.T) {
	for name, configure := range map[string]func(*tls.Config){
		"classical groups": classicalOnly,
		"TLS 1.2 only":     func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 },
	} {
		t.Run(name, func(t *testing.T) {
			url, ca := tlsServer(t, configure)
			rec := NewRecorder()
			err := get(t, Options{CPEndpoint: url, CAFile: ca, RequirePQ: true, Recorder: rec})
			if !errors.Is(err, ErrNotPostQuantum) {
				t.Fatalf("err = %v; want ErrNotPostQuantum", err)
			}
		})
	}
}

func TestPQ_StrictRefusesInsecureTransport(t *testing.T) {
	_, err := NewHTTPClient(Options{CPEndpoint: "http://cp.example.com", InsecureTransport: true, RequirePQ: true})
	if err == nil {
		t.Fatal("strict mode with insecure transport was accepted")
	}
}

func TestPQ_StrictTLSConfig(t *testing.T) {
	cfg, err := buildTLSConfig(Options{RequirePQ: true})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != tls.VersionTLS13 || len(cfg.CurvePreferences) != 1 || cfg.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatalf("strict config = min %x curves %v", cfg.MinVersion, cfg.CurvePreferences)
	}
	cfg, _ = buildTLSConfig(Options{})
	if cfg.MinVersion != tls.VersionTLS12 || len(cfg.CurvePreferences) == 0 || cfg.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatalf("default config = min %x curves %v; want TLS 1.2 and the hybrid first", cfg.MinVersion, cfg.CurvePreferences)
	}
}

func TestNegotiatedNames(t *testing.T) {
	for _, c := range []struct {
		cs   tls.ConnectionState
		want Negotiated
	}{
		{tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768}, Negotiated{"1.3", "X25519MLKEM768"}},
		{tls.ConnectionState{Version: tls.VersionTLS13, CurveID: 0x11EB}, Negotiated{"1.3", "SecP256r1MLKEM768"}},
		{tls.ConnectionState{Version: tls.VersionTLS13, CurveID: 0x11ED}, Negotiated{"1.3", "SecP384r1MLKEM1024"}},
		{tls.ConnectionState{Version: tls.VersionTLS12, CurveID: tls.CurveP256}, Negotiated{"1.2", "secp256r1"}},
		{tls.ConnectionState{Version: tls.VersionTLS12}, Negotiated{"1.2", "unknown"}},
		{tls.ConnectionState{Version: tls.VersionTLS11, CurveID: tls.CurveP521}, Negotiated{"unknown", "secp521r1"}},
	} {
		if got := negotiated(&c.cs); got != c.want {
			t.Errorf("negotiated(%x, %v) = %+v; want %+v", c.cs.Version, c.cs.CurveID, got, c.want)
		}
	}
}
