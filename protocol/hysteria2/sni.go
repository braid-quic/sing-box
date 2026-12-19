package hysteria2

import (
	"crypto/tls"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

func enforceServerName(config *tls.Config, name string) error {
	name = strings.TrimSuffix(name, ".")
	if !M.IsDomainName(name) || strings.HasSuffix(name, ".") {
		return E.New("strict_sni requires a DNS name in tls.server_name")
	}
	// Preserve the existing certificate selection and reload callback.
	next := config.GetConfigForClient
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if !M.IsDomainName(hello.ServerName) || !strings.EqualFold(hello.ServerName, name) {
			return nil, E.New("unexpected TLS server name")
		}
		if next != nil {
			return next(hello)
		}
		return nil, nil
	}
	return nil
}
