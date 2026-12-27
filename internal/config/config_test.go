package config

import (
	"path/filepath"
	"testing"
)

func TestWriteDefaultConfigRefusesOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := WriteDefault(path); err != nil {
		t.Fatal(err)
	}
	if err := WriteDefault(path); err == nil {
		t.Fatal("expected error overwriting existing config")
	}
}

func TestProvisionedPersonaUsesPublicSurface(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	cfg := Config{Profile: "legacy", Listeners: []Listener{{Protocol: "telnet", Port: 10023, PublicPort: 23, Persona: "ubuntu"}, {Protocol: "ssh", Port: 22}}}
	if err := Write(cfg, path); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	p, err := cfg.LoadPersona(path)
	if err != nil {
		t.Fatal(err)
	}
	if p.Profile != "legacy" || !p.Embedded() || len(p.Services) != 2 || p.Services[0].Port != 23 || p.Services[0].Style != "ubuntu" || p.Services[1].Port != 22 {
		t.Fatal("incorrect first-run profile or ports")
	}
	cfg.Profile = "web"
	again, err := cfg.LoadPersona(path)
	if err != nil || p.SSHKeyFP != again.SSHKeyFP || again.Profile != "legacy" {
		t.Fatal("existing identity changed on restart")
	}
}
