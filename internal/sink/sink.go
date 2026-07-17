package sink

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/thelonelyghost/vault-proxy/internal/config"
	"github.com/thelonelyghost/vault-proxy/internal/vaultclient"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

type Wrapper interface {
	Wrap(ctx context.Context, token string, payload any, ttl string) (*vaultclient.Response, error)
}

type Sink interface {
	WriteToken(ctx context.Context, token string) error
}

type FileSink struct {
	Path       string
	Mode       os.FileMode
	Owner      *int
	Group      *int
	Wrapper    Wrapper
	WrapTTL    string
	EncryptKey []byte
	DHPath     string
	DeriveKey  bool
	AAD        []byte
	AADEnv     string
}

type Envelope struct {
	PublicKey string `json:"public_key"`
	Nonce     string `json:"nonce"`
	Cipher    string `json:"ciphertext"`
	AAD       string `json:"aad,omitempty"`
}

func NewFileSink(cfg config.SinkConfig, wrapper Wrapper) (*FileSink, error) {
	path := stringOption(cfg.Options, "path")
	if path == "" {
		return nil, errors.New("file sink path is required")
	}
	mode := os.FileMode(0o640)
	if value := stringOption(cfg.Options, "mode"); value != "" {
		parsed, err := strconv.ParseUint(value, 8, 32)
		if err != nil {
			return nil, fmt.Errorf("parse file sink mode: %w", err)
		}
		mode = os.FileMode(parsed)
	}
	s := &FileSink{Path: path, Mode: mode, Wrapper: wrapper, WrapTTL: stringOption(cfg.Options, "wrap_ttl"), AADEnv: stringOption(cfg.Options, "aad_env_var")}
	if owner := intOption(cfg.Options, "owner"); owner != nil {
		s.Owner = owner
	}
	if group := intOption(cfg.Options, "group"); group != nil {
		s.Group = group
	}
	if publicKey := stringOption(cfg.Options, "dh_public_key"); publicKey != "" {
		decoded, err := base64.StdEncoding.DecodeString(publicKey)
		if err != nil {
			return nil, fmt.Errorf("decode dh_public_key: %w", err)
		}
		s.EncryptKey = decoded
	}
	if dhType := stringOption(cfg.Options, "dh_type"); dhType != "" {
		if dhType != "curve25519" {
			return nil, fmt.Errorf("unsupported dh_type %q", dhType)
		}
		s.DHPath = stringOption(cfg.Options, "dh_path")
		if s.DHPath == "" {
			return nil, errors.New("dh_path is required when dh_type is set")
		}
	}
	s.DeriveKey = boolOption(cfg.Options, "derive_key")
	if aad := stringOption(cfg.Options, "aad"); aad != "" {
		s.AAD = []byte(aad)
	}
	return s, nil
}

func (s *FileSink) WriteToken(ctx context.Context, token string) error {
	material := []byte(token)
	if s.Wrapper != nil && s.WrapTTL != "" {
		resp, err := s.Wrapper.Wrap(ctx, token, map[string]string{"token": token}, s.WrapTTL)
		if err != nil {
			return err
		}
		if resp == nil {
			return errors.New("wrap returned nil response")
		}
		if resp.StatusCode >= 400 {
			return fmt.Errorf("wrap failed with status %d", resp.StatusCode)
		}
		material = resp.Body
	}
	if key, err := s.encryptionKey(); err != nil {
		return err
	} else if len(key) > 0 {
		encrypted, err := EncryptToken(key, material, s.aad())
		if err != nil {
			return err
		}
		material = encrypted
	}
	return atomicWrite(s.Path, material, s.Mode, s.Owner, s.Group)
}

func (s *FileSink) encryptionKey() ([]byte, error) {
	if len(s.EncryptKey) > 0 {
		return s.EncryptKey, nil
	}
	if s.DHPath == "" {
		return nil, nil
	}
	data, err := os.ReadFile(filepath.Clean(s.DHPath))
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(data))
	if decoded, err := base64.StdEncoding.DecodeString(trimmed); err == nil {
		return decoded, nil
	}
	return data, nil
}

func (s *FileSink) aad() []byte {
	if s.AADEnv != "" {
		if value := os.Getenv(s.AADEnv); value != "" {
			return []byte(value)
		}
	}
	return s.AAD
}

func WriteAll(ctx context.Context, sinks []Sink, token string) error {
	var errs []error
	for _, sink := range sinks {
		if err := sink.WriteToken(ctx, token); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func EncryptToken(peerPublicKey []byte, plaintext []byte, aad []byte) ([]byte, error) {
	if len(peerPublicKey) != curve25519.PointSize {
		return nil, fmt.Errorf("peer public key must be %d bytes", curve25519.PointSize)
	}
	privateKey := make([]byte, curve25519.ScalarSize)
	if _, err := io.ReadFull(rand.Reader, privateKey); err != nil {
		return nil, err
	}
	publicKey, err := curve25519.X25519(privateKey, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	shared, err := curve25519.X25519(privateKey, peerPublicKey)
	if err != nil {
		return nil, err
	}
	key, err := deriveAESKey(shared, publicKey, peerPublicKey)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, aad)
	envelope := Envelope{
		PublicKey: base64.StdEncoding.EncodeToString(publicKey),
		Nonce:     base64.StdEncoding.EncodeToString(nonce),
		Cipher:    base64.StdEncoding.EncodeToString(ciphertext),
	}
	if len(aad) > 0 {
		envelope.AAD = base64.StdEncoding.EncodeToString(aad)
	}
	return json.Marshal(envelope)
}

func DecryptToken(privateKey []byte, envelopeBytes []byte, aad []byte) ([]byte, error) {
	var envelope Envelope
	if err := json.Unmarshal(envelopeBytes, &envelope); err != nil {
		return nil, err
	}
	publicKey, err := base64.StdEncoding.DecodeString(envelope.PublicKey)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.StdEncoding.DecodeString(envelope.Nonce)
	if err != nil {
		return nil, err
	}
	ciphertext, err := base64.StdEncoding.DecodeString(envelope.Cipher)
	if err != nil {
		return nil, err
	}
	peerPublicKey, err := curve25519.X25519(privateKey, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	shared, err := curve25519.X25519(privateKey, publicKey)
	if err != nil {
		return nil, err
	}
	key, err := deriveAESKey(shared, publicKey, peerPublicKey)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ciphertext, aad)
}

func deriveAESKey(shared []byte, publicKey []byte, peerPublicKey []byte) ([]byte, error) {
	hash := sha256.New
	salt := append(append([]byte{}, publicKey...), peerPublicKey...)
	reader := hkdf.New(hash, shared, salt, []byte("vault-proxy sink token encryption"))
	key := make([]byte, 32)
	_, err := io.ReadFull(reader, key)
	return key, err
}

func atomicWrite(path string, data []byte, mode os.FileMode, owner *int, group *int) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if owner != nil || group != nil {
		uid, gid := -1, -1
		if owner != nil {
			uid = *owner
		}
		if group != nil {
			gid = *group
		}
		if runtime.GOOS != "windows" {
			if err := tmp.Chown(uid, gid); err != nil {
				_ = tmp.Close()
				return err
			}
		}
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func stringOption(options map[string]any, key string) string {
	if options == nil {
		return ""
	}
	value, ok := options[key]
	if !ok || value == nil {
		return ""
	}
	return fmt.Sprint(value)
}

func intOption(options map[string]any, key string) *int {
	value := stringOption(options, key)
	if value == "" {
		return nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return nil
	}
	return &parsed
}

func boolOption(options map[string]any, key string) bool {
	value, ok := options[key]
	if !ok {
		return false
	}
	if boolValue, ok := value.(bool); ok {
		return boolValue
	}
	return strings.EqualFold(fmt.Sprint(value), "true")
}
