package hysteria2

import (
	"crypto/tls"
	"errors"
	"testing"
)

func TestStrictSNI(t *testing.T) {
	for _, name := range []string{"", ".", "example.test..", "127.0.0.1", "::1", "*.example.test", "example.test:443"} {
		if enforceServerName(new(tls.Config), name) == nil {
			t.Errorf("unexpectedly accepted configuration %q", name)
		}
	}
	var called int
	selected := new(tls.Config)
	originalErr := errors.New("certificate selection failed")
	config := &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			called++
			if called == 1 {
				return selected, nil
			}
			return nil, originalErr
		},
	}
	if err := enforceServerName(config, "Example.test."); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", "other.test", "sub.example.test", "example.test.invalid", "example.teſt"} {
		if _, err := config.GetConfigForClient(&tls.ClientHelloInfo{ServerName: name}); err == nil {
			t.Errorf("unexpectedly accepted SNI %q", name)
		}
	}
	if called != 0 {
		t.Fatal("called certificate selector for rejected name")
	}
	got, err := config.GetConfigForClient(&tls.ClientHelloInfo{ServerName: "example.test"})
	if got != selected || err != nil {
		t.Fatal("lost selected configuration")
	}
	_, err = config.GetConfigForClient(&tls.ClientHelloInfo{ServerName: "EXAMPLE.TEST"})
	if !errors.Is(err, originalErr) {
		t.Fatal("lost certificate selector error")
	}
	plain := new(tls.Config)
	if err := enforceServerName(plain, "example.test"); err != nil {
		t.Fatal(err)
	}
	if got, err := plain.GetConfigForClient(&tls.ClientHelloInfo{ServerName: "example.test"}); got != nil || err != nil {
		t.Fatal("expected default TLS configuration")
	}
}
