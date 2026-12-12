package transport

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"
)

// ErrNotPostQuantum is returned in strict mode when a control-plane
// connection did not negotiate the X25519MLKEM768 hybrid key exchange.
var ErrNotPostQuantum = errors.New("control plane did not negotiate post-quantum TLS (X25519MLKEM768); SB_REQUIRE_PQ_TLS is set")

// Negotiated is the TLS a control-plane response arrived over, in the
// wire form the control plane accepts (skills#125, api#359): TLSVersion
// "1.2" or "1.3", KeyExchange an IANA TLS Supported Groups name. Either
// is "unknown" when it can't be named.
type Negotiated struct {
	TLSVersion  string
	KeyExchange string
}

// PostQuantum reports whether the key exchange is a post-quantum hybrid.
func (n Negotiated) PostQuantum() bool {
	switch n.KeyExchange {
	case "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024":
		return true
	}
	return false
}

// Recorder keeps the TLS of the latest control-plane response and
// exposes it as the secrets_bridge_agent_cp_tls_info metric.
type Recorder struct {
	last atomic.Pointer[Negotiated]
}

// NewRecorder returns an empty Recorder.
func NewRecorder() *Recorder {
	registerTLSInfo()
	return &Recorder{}
}

// Last returns the latest recorded TLS, or nil before the first https
// response (and always for plain http:// in dev).
func (r *Recorder) Last() *Negotiated {
	if r == nil {
		return nil
	}
	return r.last.Load()
}

func (r *Recorder) record(n Negotiated) {
	if prev := r.last.Swap(&n); prev != nil && *prev == n {
		return
	}
	tlsInfo.Reset()
	tlsInfo.WithLabelValues(n.TLSVersion, n.KeyExchange, fmt.Sprint(n.PostQuantum())).Set(1)
}

var (
	tlsInfo = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "secrets_bridge_agent_cp_tls_info",
		Help: "TLS of the latest control-plane response: version, key exchange group and whether it is post-quantum. Always 1.",
	}, []string{"tls_version", "key_exchange", "post_quantum"})
	tlsInfoOnce sync.Once
)

func registerTLSInfo() {
	tlsInfoOnce.Do(func() { prometheus.MustRegister(tlsInfo) })
}

// Hybrid group code points from the IANA TLS Supported Groups registry,
// spelled out so this doesn't depend on which of them the Go release
// names.
const (
	groupSecP256r1MLKEM768  tls.CurveID = 0x11EB
	groupX25519MLKEM768     tls.CurveID = 0x11EC
	groupSecP384r1MLKEM1024 tls.CurveID = 0x11ED
)

// negotiated names the TLS of one connection.
func negotiated(cs *tls.ConnectionState) Negotiated {
	n := Negotiated{TLSVersion: "unknown", KeyExchange: "unknown"}
	switch cs.Version {
	case tls.VersionTLS12:
		n.TLSVersion = "1.2"
	case tls.VersionTLS13:
		n.TLSVersion = "1.3"
	}
	switch cs.CurveID {
	case groupX25519MLKEM768:
		n.KeyExchange = "X25519MLKEM768"
	case groupSecP256r1MLKEM768:
		n.KeyExchange = "SecP256r1MLKEM768"
	case groupSecP384r1MLKEM1024:
		n.KeyExchange = "SecP384r1MLKEM1024"
	case tls.X25519:
		n.KeyExchange = "x25519"
	case tls.CurveP256:
		n.KeyExchange = "secp256r1"
	case tls.CurveP384:
		n.KeyExchange = "secp384r1"
	case tls.CurveP521:
		n.KeyExchange = "secp521r1"
	}
	return n
}

// observingTransport records the TLS of every https response and, in
// strict mode, refuses one that is not post-quantum. The TLS config
// already offers only X25519MLKEM768 in strict mode, so the check is a
// second wall, not the only one.
type observingTransport struct {
	next      http.RoundTripper
	requirePQ bool
	recorder  *Recorder
}

func (t *observingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(req)
	if err != nil {
		if t.requirePQ && strings.Contains(err.Error(), "tls:") {
			return nil, fmt.Errorf("%w: %w", ErrNotPostQuantum, err)
		}
		return nil, err
	}
	if resp.TLS == nil {
		return resp, nil
	}
	n := negotiated(resp.TLS)
	if t.requirePQ && n.KeyExchange != "X25519MLKEM768" {
		_ = resp.Body.Close()
		return nil, ErrNotPostQuantum
	}
	if t.recorder != nil {
		t.recorder.record(n)
	}
	return resp, nil
}
