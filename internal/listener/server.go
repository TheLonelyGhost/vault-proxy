package listener

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thelonelyghost/vault-proxy/internal/config"
)

type Server struct {
	config     config.ListenerConfig
	handler    http.Handler
	listener   net.Listener
	httpServer *http.Server
	tlsMu      sync.RWMutex
	tlsCert    *tls.Certificate
	onError    func(error)
}

func New(cfg config.ListenerConfig, handler http.Handler) *Server {
	return &Server{config: cfg, handler: handler}
}

func (s *Server) SetErrorHandler(handler func(error)) *Server {
	s.onError = handler
	return s
}

func (s *Server) Start() error {
	ln, err := s.listen()
	if err != nil {
		return err
	}
	if s.tlsEnabled() {
		if err := s.ReloadTLS(); err != nil {
			_ = ln.Close()
			return err
		}
		tlsConfig, err := s.tlsConfig()
		if err != nil {
			_ = ln.Close()
			return err
		}
		ln = tls.NewListener(ln, tlsConfig)
	}
	s.listener = ln
	s.httpServer = &http.Server{
		Handler:           s.wrappedHandler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	if s.config.ReadHeaderTimeout != nil {
		s.httpServer.ReadHeaderTimeout = *s.config.ReadHeaderTimeout
	}
	if s.config.IdleTimeout != nil {
		s.httpServer.IdleTimeout = *s.config.IdleTimeout
	}
	if s.config.ReadTimeout != nil {
		s.httpServer.ReadTimeout = *s.config.ReadTimeout
	}
	if s.config.WriteTimeout != nil {
		s.httpServer.WriteTimeout = *s.config.WriteTimeout
	}
	go func() {
		s.handleServeError(s.httpServer.Serve(ln))
	}()
	return nil
}

func (s *Server) handleServeError(err error) {
	if err == nil || errors.Is(err, http.ErrServerClosed) || s.onError == nil {
		return
	}
	s.onError(err)
}

func (s *Server) Shutdown(ctx context.Context) error {
	var err error
	if s.httpServer != nil {
		err = s.httpServer.Shutdown(ctx)
	}
	if s.config.Type == "unix" {
		_ = os.Remove(s.address())
	}
	return err
}

func (s *Server) Address() string {
	if s.listener == nil {
		return s.address()
	}
	return s.listener.Addr().String()
}

func (s *Server) ReloadTLS() error {
	if !s.tlsEnabled() {
		return nil
	}
	if s.config.TLSCertFile == nil || s.config.TLSKeyFile == nil {
		return fmt.Errorf("tls_cert_file and tls_key_file are required when TLS is enabled")
	}
	cert, err := tls.LoadX509KeyPair(*s.config.TLSCertFile, *s.config.TLSKeyFile)
	if err != nil {
		return err
	}
	s.tlsMu.Lock()
	s.tlsCert = &cert
	s.tlsMu.Unlock()
	return nil
}

func (s *Server) listen() (net.Listener, error) {
	switch s.config.Type {
	case "tcp":
		return net.Listen("tcp", s.address())
	case "unix":
		addr := s.address()
		_ = os.Remove(addr)
		return net.Listen("unix", addr)
	default:
		return nil, fmt.Errorf("unsupported listener type %q", s.config.Type)
	}
}

func (s *Server) wrappedHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.config.MaxRequestDuration != nil && *s.config.MaxRequestDuration > 0 {
			ctx, cancel := context.WithTimeout(r.Context(), *s.config.MaxRequestDuration)
			defer cancel()
			r = r.WithContext(ctx)
		}
		if s.config.MaxTokenHeaderSize != nil && *s.config.MaxTokenHeaderSize > 0 && int64(len(r.Header.Get("X-Vault-Token"))) > *s.config.MaxTokenHeaderSize {
			s.applyCustomHeaders(w.Header(), http.StatusRequestHeaderFieldsTooLarge)
			http.Error(w, "authentication token exceeds maximum allowed header size", http.StatusRequestHeaderFieldsTooLarge)
			return
		}
		if s.config.MaxRequestSize != nil && *s.config.MaxRequestSize > 0 {
			r.Body = http.MaxBytesReader(w, r.Body, *s.config.MaxRequestSize)
		}
		recorder := &statusRecorder{ResponseWriter: w, status: http.StatusOK, apply: s.applyCustomHeaders}
		s.handler.ServeHTTP(recorder, r)
	})
}

func (s *Server) address() string {
	if s.config.Type == "unix" && s.config.SocketPath != nil {
		return *s.config.SocketPath
	}
	if s.config.Address != nil {
		return *s.config.Address
	}
	if s.config.Type == "tcp" {
		return "127.0.0.1:8200"
	}
	return ""
}

func (s *Server) tlsEnabled() bool {
	if s.config.TLSDisable != nil {
		return !*s.config.TLSDisable
	}
	return s.config.TLSCertFile != nil || s.config.TLSKeyFile != nil
}

func (s *Server) tlsConfig() (*tls.Config, error) {
	out := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: s.getCertificate}
	if s.config.TLSMinVersion != nil {
		version, err := parseTLSVersion(*s.config.TLSMinVersion)
		if err != nil {
			return nil, err
		}
		out.MinVersion = version
	}
	if s.config.TLSMaxVersion != nil {
		version, err := parseTLSVersion(*s.config.TLSMaxVersion)
		if err != nil {
			return nil, err
		}
		out.MaxVersion = version
	}
	if s.config.TLSCipherSuites != nil && *s.config.TLSCipherSuites != "" {
		cipherSuites, err := parseCipherSuites(*s.config.TLSCipherSuites)
		if err != nil {
			return nil, err
		}
		out.CipherSuites = cipherSuites
	}
	if s.config.TLSClientCAFile != nil && *s.config.TLSClientCAFile != "" {
		pemBytes, err := os.ReadFile(*s.config.TLSClientCAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("parse tls_client_ca_file %q", *s.config.TLSClientCAFile)
		}
		out.ClientCAs = pool
	}
	switch {
	case boolValue(s.config.TLSRequireClientCert):
		if out.ClientCAs == nil {
			return nil, fmt.Errorf("tls_client_ca_file is required when tls_require_and_verify_client_cert is true")
		}
		out.ClientAuth = tls.RequireAndVerifyClientCert
	case boolValue(s.config.TLSDisableClientCert):
		out.ClientAuth = tls.NoClientCert
	default:
		out.ClientAuth = tls.RequestClientCert
	}
	return out, nil
}

func parseTLSVersion(value string) (uint16, error) {
	switch value {
	case "tls10":
		return tls.VersionTLS10, nil
	case "tls11":
		return tls.VersionTLS11, nil
	case "tls12":
		return tls.VersionTLS12, nil
	case "tls13":
		return tls.VersionTLS13, nil
	default:
		return 0, fmt.Errorf("unsupported TLS version %q", value)
	}
}

func parseCipherSuites(value string) ([]uint16, error) {
	byName := map[string]uint16{}
	for _, suite := range tls.CipherSuites() {
		byName[suite.Name] = suite.ID
	}
	for _, suite := range tls.InsecureCipherSuites() {
		byName[suite.Name] = suite.ID
	}
	var out []uint16
	for _, part := range strings.Split(value, ",") {
		name := strings.TrimSpace(part)
		if name == "" {
			continue
		}
		id, ok := byName[name]
		if !ok {
			return nil, fmt.Errorf("unsupported TLS cipher suite %q", name)
		}
		out = append(out, id)
	}
	return out, nil
}

type statusRecorder struct {
	http.ResponseWriter
	status  int
	written bool
	apply   func(http.Header, int)
}

func (w *statusRecorder) WriteHeader(status int) {
	if w.written {
		return
	}
	w.status = status
	if w.apply != nil {
		w.apply(w.Header(), status)
	}
	w.written = true
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusRecorder) Write(p []byte) (int, error) {
	if !w.written {
		w.WriteHeader(w.status)
	}
	return w.ResponseWriter.Write(p)
}

func (s *Server) applyCustomHeaders(headers http.Header, status int) {
	for _, key := range []string{"default", statusClass(status), strconv.Itoa(status)} {
		for name, values := range s.config.CustomResponseHeaders[key] {
			if strings.HasPrefix(http.CanonicalHeaderKey(name), "X-Vault-") {
				continue
			}
			headers.Del(name)
			for _, value := range values {
				headers.Add(name, value)
			}
		}
	}
}

func statusClass(status int) string {
	return strconv.Itoa(status/100) + "xx"
}

func boolValue(v *bool) bool {
	return v != nil && *v
}

func (s *Server) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.tlsMu.RLock()
	defer s.tlsMu.RUnlock()
	if s.tlsCert == nil {
		return nil, fmt.Errorf("TLS certificate not loaded")
	}
	return s.tlsCert, nil
}
