package main

import (
	"io"
	"testing"
)

// skills#125: SB_REQUIRE_PQ_TLS and --require-pq-tls turn on strict
// post-quantum TLS; it is off by default.
func TestLoadConfig_RequirePQTLS(t *testing.T) {
	t.Setenv("SB_CP_ENDPOINT", "https://cp.example.com")
	t.Setenv("SB_REQUIRE_PQ_TLS", "")
	cfg, err := loadConfig(nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RequirePQTLS {
		t.Fatal("strict post-quantum TLS is on by default")
	}

	t.Setenv("SB_REQUIRE_PQ_TLS", "true")
	if cfg, err = loadConfig(nil, io.Discard); err != nil || !cfg.RequirePQTLS {
		t.Fatalf("SB_REQUIRE_PQ_TLS=true: RequirePQTLS %v err %v", cfg.RequirePQTLS, err)
	}

	t.Setenv("SB_REQUIRE_PQ_TLS", "")
	if cfg, err = loadConfig([]string{"--require-pq-tls"}, io.Discard); err != nil || !cfg.RequirePQTLS {
		t.Fatalf("--require-pq-tls: RequirePQTLS %v err %v", cfg.RequirePQTLS, err)
	}
}
