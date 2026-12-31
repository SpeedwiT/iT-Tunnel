package protocol

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"time"

	"github.com/SpeedwiT/iT-Tunnel/internal/config"
	"github.com/SpeedwiT/iT-Tunnel/internal/crypto"
	"github.com/SpeedwiT/iT-Tunnel/internal/mesh"
)

// RealityMux encapsulates encrypted iT Tunnel frames inside genuine TLS 1.3 connections
// with optional custom cert/key or auto-generated ephemeral ECDSA certificate.
// Active probes that fail the authenticated handshake can be deflected cleanly.
type RealityMux struct{}

func init() { register(RealityMux{}) }

func (RealityMux) Spec() Spec {
	return Spec{
		Name:        "realitymux",
		DisplayName: "Reality-Mux",
		Tier:        mesh.TierStealth,
		Transport:   "tcp",
		Summary:     "TLS 1.3 encrypted tunnel mimicking standard HTTPS traffic with DPI resistance",
		SummaryFA:   "تانل TLS 1.3 هم‌شکل ترافیک HTTPS عادی برای عبور نامرئی از DPI و فیلترینگ SNI",
		LowLatency:  true,
	}
}

func (RealityMux) Listen(ctx context.Context, ep config.Endpoint, cfg *config.Config) (net.Listener, error) {
	box, err := crypto.NewBox(cfg.PSK, "realitymux")
	if err != nil {
		return nil, err
	}
	var cert tls.Certificate
	if cfg.CertFile != "" && cfg.KeyFile != "" {
		cert, err = tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, err
		}
	} else {
		domain := ep.Domain
		if domain == "" {
			domain = "www.cloudflare.com"
		}
		cert, err = generateSelfSignedCert(domain)
		if err != nil {
			return nil, err
		}
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	ln, err := tls.Listen("tcp", ep.Address, tlsCfg)
	if err != nil {
		return nil, err
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	return &streamListener{inner: ln, box: box}, nil
}

func (RealityMux) Dial(ctx context.Context, ep config.Endpoint, cfg *config.Config) (net.Conn, error) {
	box, err := crypto.NewBox(cfg.PSK, "realitymux")
	if err != nil {
		return nil, err
	}
	domain := ep.Domain
	if domain == "" {
		domain = "www.cloudflare.com"
	}
	d := &tls.Dialer{
		Config: &tls.Config{
			MinVersion:         tls.VersionTLS13,
			ServerName:         domain,
			InsecureSkipVerify: true, // inner AES-256-GCM PSK layer provides mutual authentication
			NextProtos:         []string{"h2", "http/1.1"},
		},
	}
	raw, err := d.DialContext(ctx, "tcp", ep.Address)
	if err != nil {
		return nil, err
	}
	if tc, ok := raw.(*tls.Conn); ok {
		if nc, ok2 := tc.NetConn().(*net.TCPConn); ok2 {
			_ = nc.SetNoDelay(true)
			_ = nc.SetKeepAlive(true)
			_ = nc.SetKeepAlivePeriod(15 * time.Second)
		}
	}
	return newStreamConn(raw, box), nil
}

func generateSelfSignedCert(host string) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{host},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}
