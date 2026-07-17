package cache

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/hashicorp/go-kms-wrapping/wrappers/aead/v2"
	bolt "go.etcd.io/bbolt"
	"google.golang.org/protobuf/proto"

	"github.com/thelonelyghost/vault-proxy/internal/vaultclient"
)

const (
	vaultCacheDBFile                  = "vault-agent-cache.db"
	vaultBucketMeta                   = "meta"
	vaultBucketToken                  = "token"
	vaultBucketLease                  = "lease"
	vaultBucketLookup                 = "lookup"
	vaultBucketStaticSecret           = "static-secret"
	vaultBucketTokenCapabilities      = "token-capabilities"
	vaultStorageVersionKey            = "version"
	vaultStorageVersion               = "2"
	vaultAutoAuthTokenKey             = "auto-auth-token" // #nosec G101 - BoltDB metadata key name, not a credential.
	vaultRetrievalTokenMaterialKey    = "retrieval-token-material"
	vaultDefaultServiceAccountJWTPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	vaultWrapperKeyID                 = "root"
)

type vaultIndex struct {
	ID            string
	Token         string
	Tokens        map[string]struct{}
	TokenParent   string
	TokenAccessor string
	Namespace     string
	RequestPath   string
	Versions      map[int][]byte
	Lease         string
	LeaseToken    string
	Response      []byte
	RequestMethod string
	RequestToken  string
	RequestHeader http.Header
	LastRenewed   time.Time
	Type          string
}

type vaultCapabilitiesIndex struct {
	ID            string
	Token         string
	ReadablePaths map[string]struct{}
}

func (s *Store) saveVaultPersistent(_ []byte) error {
	aad, err := s.serviceAccountAAD()
	if err != nil {
		return err
	}
	wrapper, retrievalToken, err := newVaultWrapper(nil)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.persistPath, 0o700); err != nil {
		return err
	}
	db, err := openVaultBolt(s.persistPath)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	if err := db.Update(func(tx *bolt.Tx) error {
		if err := createVaultBoltSchema(tx); err != nil {
			return err
		}
		if err := tx.Bucket([]byte(vaultBucketMeta)).Put([]byte(vaultRetrievalTokenMaterialKey), retrievalToken); err != nil {
			return err
		}
		return nil
	}); err != nil {
		return err
	}

	s.mu.Lock()
	entries := make([]Entry, 0, len(s.entries))
	for _, entry := range s.entries {
		entries = append(entries, entry)
	}
	staticAuth := make(map[string]struct{}, len(s.staticAuth))
	for key := range s.staticAuth {
		staticAuth[key] = struct{}{}
	}
	s.mu.Unlock()

	ctx := context.Background()
	for _, entry := range entries {
		index, bucket := entry.vaultIndex()
		if bucket == "" {
			continue
		}
		data, err := json.Marshal(index)
		if err != nil {
			return err
		}
		if err := vaultBoltSet(ctx, db, wrapper, aad, index.ID, data, bucket); err != nil {
			return err
		}
	}
	for key := range staticAuth {
		token, namespace, logicalPath, ok := splitStaticAuthKey(key)
		if !ok {
			continue
		}
		index := vaultCapabilitiesIndex{ID: token, Token: token, ReadablePaths: map[string]struct{}{staticPathKey(namespace, logicalPath): {}}}
		data, err := json.Marshal(index)
		if err != nil {
			return err
		}
		if err := vaultBoltSet(ctx, db, wrapper, aad, index.ID, data, vaultBucketTokenCapabilities); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) restoreVaultPersistent(autoAuthTokenValid bool) error {
	dbPath := filepath.Join(s.persistPath, vaultCacheDBFile)
	if !autoAuthTokenValid {
		if !s.keepAfterImport {
			_ = os.Remove(dbPath)
		}
		return nil
	}
	aad, err := s.serviceAccountAAD()
	if err != nil {
		return err
	}
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	db, err := openVaultBolt(s.persistPath)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	retrievalToken, err := vaultBoltRetrievalToken(db)
	if err != nil {
		return err
	}
	if len(retrievalToken) == 0 {
		return nil
	}
	wrapper, _, err := newVaultWrapper(retrievalToken)
	if err != nil {
		return err
	}
	ctx := context.Background()
	for _, bucket := range []string{vaultBucketToken, vaultBucketLease, vaultBucketStaticSecret} {
		items, err := vaultBoltGetByType(ctx, db, wrapper, aad, bucket)
		if err != nil {
			return err
		}
		for _, item := range items {
			var index vaultIndex
			if err := json.Unmarshal(item, &index); err != nil {
				return err
			}
			entry, ok := entryFromVaultIndex(index)
			if !ok || entry.expired(time.Now()) {
				continue
			}
			s.put(entry)
			if entry.static() {
				s.mu.Lock()
				s.staticByPath[staticPathKey(entry.Namespace, logicalVaultPath(entry.RequestPath))] = entry.Key
				s.mu.Unlock()
			}
		}
	}
	capabilityItems, err := vaultBoltGetByType(ctx, db, wrapper, aad, vaultBucketTokenCapabilities)
	if err != nil {
		return err
	}
	for _, item := range capabilityItems {
		var index vaultCapabilitiesIndex
		if err := json.Unmarshal(item, &index); err != nil {
			return err
		}
		s.mu.Lock()
		for pathKey := range index.ReadablePaths {
			namespace, logicalPath, ok := splitStaticPathKey(pathKey)
			if ok {
				s.staticAuth[staticAuthKey(index.Token, namespace, logicalPath)] = struct{}{}
			}
		}
		s.mu.Unlock()
	}
	if !s.keepAfterImport {
		_ = os.Remove(dbPath)
	}
	return nil
}

func (s *Store) serviceAccountAAD() (string, error) {
	path := s.serviceAcctPath
	if path == "" {
		path = vaultDefaultServiceAccountJWTPath
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("failed to read service account token from %s: %w", path, err)
	}
	return strings.TrimSpace(string(data)), nil
}

func openVaultBolt(dir string) (*bolt.DB, error) {
	return bolt.Open(filepath.Join(dir, vaultCacheDBFile), 0o600, &bolt.Options{Timeout: time.Second})
}

func createVaultBoltSchema(tx *bolt.Tx) error {
	for _, bucket := range []string{vaultBucketToken, vaultBucketLease, vaultBucketLookup, vaultBucketStaticSecret, vaultBucketTokenCapabilities} {
		if _, err := tx.CreateBucketIfNotExists([]byte(bucket)); err != nil {
			return err
		}
	}
	meta, err := tx.CreateBucketIfNotExists([]byte(vaultBucketMeta))
	if err != nil {
		return err
	}
	return meta.Put([]byte(vaultStorageVersionKey), []byte(vaultStorageVersion))
}

func newVaultWrapper(key []byte) (wrapping.Wrapper, []byte, error) {
	rootKey := key
	if len(rootKey) == 0 {
		rootKey = make([]byte, 32)
		if _, err := rand.Read(rootKey); err != nil {
			return nil, nil, err
		}
	}
	if len(rootKey) != 32 {
		return nil, nil, fmt.Errorf("invalid persistent cache key size %d", len(rootKey))
	}
	wrapper := aead.NewWrapper()
	if _, err := wrapper.SetConfig(context.Background(), wrapping.WithConfigMap(map[string]string{"key_id": vaultWrapperKeyID})); err != nil {
		return nil, nil, err
	}
	if err := wrapper.SetAesGcmKeyBytes(rootKey); err != nil {
		return nil, nil, err
	}
	return wrapper, rootKey, nil
}

func vaultBoltSet(ctx context.Context, db *bolt.DB, wrapper wrapping.Wrapper, aad string, id string, plaintext []byte, bucket string) error {
	blob, err := wrapper.Encrypt(ctx, plaintext, wrapping.WithAad([]byte(aad)))
	if err != nil {
		return err
	}
	data, err := proto.Marshal(blob)
	if err != nil {
		return err
	}
	return db.Update(func(tx *bolt.Tx) error {
		key := []byte(id)
		if bucket == vaultBucketLease {
			leaseBucket := tx.Bucket([]byte(vaultBucketLease))
			seq, err := leaseBucket.NextSequence()
			if err != nil {
				return err
			}
			key = make([]byte, 8)
			binary.BigEndian.PutUint64(key, seq)
			if err := tx.Bucket([]byte(vaultBucketLookup)).Put([]byte(id), key); err != nil {
				return err
			}
		}
		if bucket == vaultBucketToken {
			if err := tx.Bucket([]byte(vaultBucketMeta)).Put([]byte(vaultAutoAuthTokenKey), data); err != nil {
				return err
			}
		}
		return tx.Bucket([]byte(bucket)).Put(key, data)
	})
}

func vaultBoltGetByType(ctx context.Context, db *bolt.DB, wrapper wrapping.Wrapper, aad string, bucket string) ([][]byte, error) {
	var out [][]byte
	err := db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucket))
		if b == nil {
			return fmt.Errorf("bucket %q not found", bucket)
		}
		return b.ForEach(func(_, ciphertext []byte) error {
			var blob wrapping.BlobInfo
			if err := proto.Unmarshal(ciphertext, &blob); err != nil {
				return err
			}
			plaintext, err := wrapper.Decrypt(ctx, &blob, wrapping.WithAad([]byte(aad)))
			if err != nil {
				return err
			}
			out = append(out, plaintext)
			return nil
		})
	})
	return out, err
}

func vaultBoltRetrievalToken(db *bolt.DB) ([]byte, error) {
	var token []byte
	err := db.View(func(tx *bolt.Tx) error {
		meta := tx.Bucket([]byte(vaultBucketMeta))
		if meta == nil {
			return fmt.Errorf("bucket %q not found", vaultBucketMeta)
		}
		value := meta.Get([]byte(vaultRetrievalTokenMaterialKey))
		if value != nil {
			token = append([]byte(nil), value...)
		}
		return nil
	})
	return token, err
}

func (e Entry) vaultIndex() (vaultIndex, string) {
	index := vaultIndex{
		ID:            e.Key,
		Token:         e.Token,
		TokenAccessor: e.TokenAccessor,
		Namespace:     e.Namespace,
		RequestPath:   e.RequestPath,
		Lease:         e.LeaseID,
		LeaseToken:    e.ManagedByToken,
		Response:      serializeHTTPResponse(e.Response),
		RequestMethod: http.MethodGet,
		RequestToken:  e.ManagedByToken,
		LastRenewed:   e.CreatedAt,
	}
	switch {
	case e.static():
		index.Type = vaultBucketStaticSecret
		index.Tokens = map[string]struct{}{}
		return index, vaultBucketStaticSecret
	case e.LeaseID != "" || e.Token != "":
		index.Type = vaultBucketLease
		return index, vaultBucketLease
	default:
		return vaultIndex{}, ""
	}
}

func entryFromVaultIndex(index vaultIndex) (Entry, bool) {
	resp, ok := parseSerializedHTTPResponse(index.Response)
	if !ok {
		return Entry{}, false
	}
	entry := Entry{
		Key:            index.ID,
		Response:       resp,
		Token:          index.Token,
		TokenAccessor:  index.TokenAccessor,
		LeaseID:        index.Lease,
		ManagedByToken: index.LeaseToken,
		RequestPath:    index.RequestPath,
		Namespace:      index.Namespace,
		CreatedAt:      index.LastRenewed,
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now()
	}
	secret, _ := parseSecret(resp.Body)
	if entry.Token != "" {
		entry.ExpiresAt = expirationFrom(entry.CreatedAt, secret.Auth.LeaseDuration)
		entry.MaxExpiresAt = expirationFrom(entry.CreatedAt, secret.Auth.MaxTTL)
		entry.Renewable = secret.Auth.Renewable
	} else if entry.LeaseID != "" {
		entry.ExpiresAt = expirationFrom(entry.CreatedAt, secret.LeaseDuration)
		entry.MaxExpiresAt = expirationFrom(entry.CreatedAt, secret.MaxTTL)
		entry.Renewable = secret.Renewable
	}
	return entry, true
}

func expirationFrom(base time.Time, seconds int) time.Time {
	if seconds <= 0 {
		return time.Time{}
	}
	return base.Add(time.Duration(seconds) * time.Second)
}

func serializeHTTPResponse(resp vaultclient.Response) []byte {
	httpResp := &http.Response{StatusCode: resp.StatusCode, Status: fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode)), Header: resp.Header.Clone(), Body: io.NopCloser(bytes.NewReader(resp.Body))}
	if httpResp.StatusCode == 0 {
		httpResp.StatusCode = http.StatusOK
		httpResp.Status = "200 OK"
	}
	var buf bytes.Buffer
	if err := httpResp.Write(&buf); err != nil {
		return append([]byte(nil), resp.Body...)
	}
	return buf.Bytes()
}

func parseSerializedHTTPResponse(data []byte) (vaultclient.Response, bool) {
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(data)), nil)
	if err != nil {
		return vaultclient.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: append([]byte(nil), data...)}, true
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return vaultclient.Response{}, false
	}
	return vaultclient.Response{StatusCode: resp.StatusCode, Header: resp.Header.Clone(), Body: body}, true
}
