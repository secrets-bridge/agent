// Package transport builds the HTTPS client the agent runtime and the
// enroll and rotate-key subcommands use to reach the control plane: https
// only unless explicitly opted out for dev, TLS 1.2 minimum, post-quantum
// key exchange preferred (required in strict mode), an optional pinned CA
// and SNI override, and no redirects.
package transport

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Options are the transport settings shared by the runtime and the CLI.
type Options struct {
	CPEndpoint        string
	InsecureTransport bool
	CAFile            string
	TLSServerName     string
	// RequirePQ is strict mode (SB_REQUIRE_PQ_TLS, skills#125): TLS 1.3
	// with the X25519MLKEM768 hybrid key exchange only. A control plane
	// that can't negotiate it fails the handshake.
	RequirePQ bool
	// Recorder, when set, records the TLS each control-plane response
	// was received over.
	Recorder *Recorder
}

// ValidateEndpoint enforces the transit-security posture:
//
//   - Default: SB_CP_ENDPOINT must use https://. Anything else is a
//     hard error at startup so a misconfigured deployment fails to
//     come up rather than silently leaking plaintext.
//   - Opt-in dev override: SB_INSECURE_TRANSPORT=true allows http://.
//     The caller is expected to log a loud warning when this is set.
//
// Returns the parsed URL on success.
func ValidateEndpoint(endpoint string, insecure bool) (*url.URL, error) {
	if endpoint == "" {
		return nil, errors.New("the control plane endpoint (SB_CP_ENDPOINT or --cp-endpoint) is required")
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		// url.Parse errors quote the whole raw URL, userinfo included;
		// keep only the reason so the startup error log can't carry a
		// credential embedded in SB_CP_ENDPOINT (AGT-N-08).
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return nil, fmt.Errorf("the control plane endpoint is not a valid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		return u, nil
	case "http":
		if !insecure {
			return nil, errors.New(
				"the control plane endpoint uses plain http://, refusing; " +
					"use https://, or set SB_INSECURE_TRANSPORT=true (--insecure-transport) for dev only")
		}
		return u, nil
	default:
		return nil, fmt.Errorf("the control plane endpoint scheme %q must be https:// (or http:// with --insecure-transport)", u.Scheme)
	}
}

// NewHTTPClient constructs the HTTP client the agent uses for all
// CP traffic. When the endpoint is https:// the client gets a TLS
// config built from system roots + any operator-supplied CA file +
// optional SNI override. For http:// (dev mode) we still build the
// same client, just without TLS — the transport is plain. The client
// never follows redirects.
func NewHTTPClient(cfg Options) (*http.Client, error) {
	if cfg.RequirePQ && cfg.InsecureTransport {
		return nil, errors.New("SB_REQUIRE_PQ_TLS and SB_INSECURE_TRANSPORT contradict each other: strict post-quantum TLS needs https://")
	}
	tlsCfg, err := buildTLSConfig(cfg)
	if err != nil {
		return nil, err
	}

	base := &http.Transport{
		TLSClientConfig:       tlsCfg,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       60 * time.Second,
		MaxIdleConns:          16,
	}
	return &http.Client{
		Timeout:       30 * time.Second,
		Transport:     &observingTransport{next: base, requirePQ: cfg.RequirePQ, recorder: cfg.Recorder},
		CheckRedirect: refuseRedirect,
	}, nil
}

// refuseRedirect stops the agent's HTTP client from following any
// redirect (AGT-N-02). Go re-sends custom headers such as X-Agent-Secret
// to the Location host, including an https -> http downgrade to another
// host, so a 3xx from the CP is returned to the caller as-is and treated
// as an error there.
func refuseRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// buildTLSConfig returns the *tls.Config to install on the HTTP
// client. Even when the endpoint is plain http:// we return a default
// TLS config so the same client can be reused if the operator
// switches to https:// at runtime.
//
// Behavior:
//   - CAFile is empty → trust system roots only (the default).
//   - CAFile is set → load that PEM bundle as the ONLY trust anchor.
//     System roots are intentionally NOT mixed in to keep the trust
//     boundary tight.
//   - TLSServerName is set → overrides SNI / cert-name verification.
func buildTLSConfig(cfg Options) (*tls.Config, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Set explicitly so a GODEBUG can't silently drop the hybrid
		// post-quantum group (skills#125).
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
	}
	if cfg.RequirePQ {
		tlsCfg.MinVersion = tls.VersionTLS13
		tlsCfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	if cfg.TLSServerName != "" {
		tlsCfg.ServerName = cfg.TLSServerName
	}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file %q: %w", cfg.CAFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("CA file %q contained no usable certificates", cfg.CAFile)
		}
		tlsCfg.RootCAs = pool
	}
	return tlsCfg, nil
}

// RedactEndpoint returns the CP endpoint for logging with userinfo, query
// and fragment removed, so credentials embedded in the endpoint never
// reach the logs (AGT-N-08).
func RedactEndpoint(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<unparseable endpoint>"
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}
