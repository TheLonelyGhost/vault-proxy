package sink

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/thelonelyghost/vault-proxy/internal/config"
	"github.com/thelonelyghost/vault-proxy/internal/vaultclient"
	"golang.org/x/crypto/curve25519"
)

func TestFileSinkWritesAtomicallyWithMode(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "token")
	s, err := NewFileSink(config.SinkConfig{Type: "file", Options: map[string]any{"path": path, "mode": "0640"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.WriteToken(context.Background(), "token"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "token" {
		t.Fatalf("data = %q", data)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o640 {
			t.Fatalf("mode = %o", info.Mode().Perm())
		}
	}
}

type fakeWrapper struct{ body []byte }

func (w fakeWrapper) Wrap(_ context.Context, token string, payload any, ttl string) (*vaultclient.Response, error) {
	if token != "token" || ttl != "5m" {
		return nil, errors.New("bad wrap input")
	}
	return &vaultclient.Response{StatusCode: 200, Body: w.body}, nil
}

func TestFileSinkWrapsToken(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "token")
	s, err := NewFileSink(config.SinkConfig{Type: "file", Options: map[string]any{"path": path, "wrap_ttl": "5m"}}, fakeWrapper{body: []byte(`{"wrap_info":{}}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.WriteToken(context.Background(), "token"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `{"wrap_info":{}}` {
		t.Fatalf("data = %s", data)
	}
}

func TestEncryptDecryptToken(t *testing.T) {
	t.Parallel()

	privateKey := make([]byte, curve25519.ScalarSize)
	privateKey[0] = 1
	publicKey, err := curve25519.X25519(privateKey, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := EncryptToken(publicKey, []byte("token"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := DecryptToken(privateKey, envelope, []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	if string(plaintext) != "token" {
		t.Fatalf("plaintext = %s", plaintext)
	}
	if _, err := DecryptToken(privateKey, envelope, []byte("wrong")); err == nil {
		t.Fatal("expected AAD failure")
	}
}

type failingSink struct{}

func (f failingSink) WriteToken(context.Context, string) error { return errors.New("boom") }

func TestWriteAllAggregatesErrors(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "token")
	s, err := NewFileSink(config.SinkConfig{Type: "file", Options: map[string]any{"path": path}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = WriteAll(context.Background(), []Sink{s, failingSink{}}, "token")
	if err == nil {
		t.Fatal("expected error")
	}
	if data, readErr := os.ReadFile(path); readErr != nil || string(data) != "token" {
		t.Fatalf("file write failed data=%q err=%v", data, readErr)
	}
}

func TestFileSinkAADEnvAndOptions(t *testing.T) {
	t.Setenv("TOKEN_AAD", "env-aad")
	privateKey := make([]byte, curve25519.ScalarSize)
	privateKey[0] = 2
	publicKey, err := curve25519.X25519(privateKey, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "token")
	s, err := NewFileSink(config.SinkConfig{Type: "file", Options: map[string]any{"path": path, "dh_public_key": base64.StdEncoding.EncodeToString(publicKey), "aad_env_var": "TOKEN_AAD", "derive_key": true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.WriteToken(context.Background(), "secret"); err != nil {
		t.Fatal(err)
	}
	envelope, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := DecryptToken(privateKey, envelope, []byte("env-aad"))
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != "secret" {
		t.Fatalf("plain = %s", plain)
	}
}

func TestSinkErrorBranches(t *testing.T) {
	t.Parallel()

	if _, err := NewFileSink(config.SinkConfig{Type: "file"}, nil); err == nil {
		t.Fatal("expected missing path")
	}
	if _, err := NewFileSink(config.SinkConfig{Type: "file", Options: map[string]any{"path": "x", "mode": "bad"}}, nil); err == nil {
		t.Fatal("expected bad mode")
	}
	if _, err := NewFileSink(config.SinkConfig{Type: "file", Options: map[string]any{"path": "x", "dh_public_key": "bad"}}, nil); err == nil {
		t.Fatal("expected bad public key")
	}
	if _, err := EncryptToken([]byte("short"), []byte("token"), nil); err == nil {
		t.Fatal("expected short key error")
	}
	if _, err := DecryptToken(make([]byte, curve25519.ScalarSize), []byte("bad"), nil); err == nil {
		t.Fatal("expected bad envelope")
	}
}
