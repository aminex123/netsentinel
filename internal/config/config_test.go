package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRefusesInsecureRemoteBind(t *testing.T) {
	cfg := Default()
	cfg.Server.Bind = "0.0.0.0:8080"
	cfg.Server.RequireAuth = false
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for non-loopback bind with require_auth=false")
	}
}

func TestAllowsLoopbackBind(t *testing.T) {
	cfg := Default()
	cfg.Server.Bind = "127.0.0.1:8080"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.IsLoopbackBind() {
		t.Fatal("expected IsLoopbackBind to be true")
	}
}

func TestRejectsUnknownYAMLKey(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(p, []byte("unknown_section:\n  foo: bar\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Fatal("expected error for unknown YAML key")
	}
}

func TestValidatesTrustedGatewayAndCIDR(t *testing.T) {
	cfg := Default()
	cfg.Network.ExpectedCIDRs = []string{"not-a-cidr"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected invalid CIDR error")
	}

	cfg = Default()
	cfg.Network.ExpectedCIDRs = []string{"192.0.2.0/24"}
	cfg.Network.TrustedGateways = []TrustedGateway{{IP: "192.0.2.1", MAC: "AA:BB:CC:DD:EE:FF"}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	mac, ok := cfg.TrustedGatewayMAC("192.0.2.1")
	if !ok || mac != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("expected normalized MAC, got %q (ok=%v)", mac, ok)
	}
}
