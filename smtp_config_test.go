package smtp

import (
	"crypto/tls"
	"testing"
	"time"
)

func TestNewAppliesDefaults(t *testing.T) {
	tests := []struct {
		name     string
		security Security
		port     int
	}{
		{name: "STARTTLS", security: STARTTLS, port: 587},
		{name: "default security", port: 587},
		{name: "implicit TLS", security: ImplicitTLS, port: 465},
		{name: "plaintext", security: Plaintext, port: 25},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transport, err := New(Config{Host: "relay.example.test", Security: test.security})
			if err != nil {
				t.Fatal(err)
			}
			if transport.config.Port != test.port {
				t.Errorf("default port = %d, want %d", transport.config.Port, test.port)
			}
			if transport.config.Timeout != time.Minute {
				t.Errorf("default timeout = %s, want 1m", transport.config.Timeout)
			}
			if transport.config.TLS.MinVersion != tls.VersionTLS12 {
				t.Errorf("minimum TLS version = %d, want TLS 1.2", transport.config.TLS.MinVersion)
			}
		})
	}
}

func TestNewRejectsInvalidConfiguration(t *testing.T) {
	tests := []struct {
		name   string
		config Config
	}{
		{name: "empty host"},
		{name: "whitespace host", config: Config{Host: " \t "}},
		{name: "unknown security", config: Config{Host: "relay.example.test", Security: "opportunistic"}},
		{name: "negative port", config: Config{Host: "relay.example.test", Port: -1}},
		{name: "port above range", config: Config{Host: "relay.example.test", Port: 65536}},
		{name: "negative timeout", config: Config{Host: "relay.example.test", Timeout: -time.Nanosecond}},
		{name: "plaintext authentication", config: Config{Host: "relay.example.test", Security: Plaintext, Username: "user"}},
		{name: "password without username", config: Config{Host: "relay.example.test", Password: "secret"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := New(test.config); err == nil {
				t.Fatal("New succeeded for invalid configuration")
			}
		})
	}
}

func TestNewClonesAndHardensTLSConfiguration(t *testing.T) {
	custom := &tls.Config{MinVersion: tls.VersionTLS10}
	transport, err := New(Config{Host: "relay.example.test", Port: 2525, TLS: custom})
	if err != nil {
		t.Fatal(err)
	}
	if transport.config.Port != 2525 {
		t.Fatalf("explicit port = %d, want 2525", transport.config.Port)
	}
	if transport.config.TLS == custom {
		t.Fatal("New retained the caller's TLS config pointer")
	}
	if custom.MinVersion != tls.VersionTLS10 {
		t.Fatalf("New modified caller's TLS config: minimum version = %d", custom.MinVersion)
	}
	if transport.config.TLS.MinVersion != tls.VersionTLS12 {
		t.Fatalf("minimum TLS version = %d, want TLS 1.2", transport.config.TLS.MinVersion)
	}
	if transport.config.TLS.ServerName != "relay.example.test" {
		t.Fatalf("default TLS server name = %q", transport.config.TLS.ServerName)
	}
}
