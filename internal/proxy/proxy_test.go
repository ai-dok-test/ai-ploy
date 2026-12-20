package proxy

import (
	"strings"
	"testing"

	"aiploy/internal/config"
)

func TestRenderInternalCA(t *testing.T) {
	cfg := config.Defaults()
	cfg.Domain = "example.com"
	out := Render(cfg, []Route{{Host: "shop.dev.example.com", Upstream: "127.0.0.1:32768"}})
	for _, want := range []string{"local_certs", "ai-ploy Local Authority", "ca.example.com", "shop.dev.example.com", "reverse_proxy 127.0.0.1:32768", "308"} {
		if !strings.Contains(out, want) {
			t.Fatalf("internal render fehlt %q\n%s", want, out)
		}
	}
}

func TestRenderACME(t *testing.T) {
	cfg := config.Defaults()
	cfg.Domain = "example.com"
	cfg.TLSMode = "acme"
	cfg.ACMEEmail = "ops@example.com"
	out := Render(cfg, []Route{{Host: "shop.dev.example.com", Upstream: "127.0.0.1:32768"}})
	if !strings.Contains(out, "email ops@example.com") {
		t.Fatalf("acme email fehlt\n%s", out)
	}
	if strings.Contains(out, "local_certs") {
		t.Fatalf("acme darf keine lokale CA nutzen\n%s", out)
	}
}

func TestRenderBasicAuth(t *testing.T) {
	cfg := config.Defaults()
	cfg.Domain = "example.com"
	out := Render(cfg, []Route{{Host: "x.prev.example.com", Upstream: "127.0.0.1:1", AuthHash: "$2a$10$abc"}})
	if !strings.Contains(out, "basic_auth") || !strings.Contains(out, "$2a$10$abc") {
		t.Fatalf("basic_auth fehlt\n%s", out)
	}
}
