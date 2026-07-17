package cache

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/thelonelyghost/vault-proxy/internal/config"
	"github.com/thelonelyghost/vault-proxy/internal/vaultclient"
)

type ClearRequest struct {
	Type          string `json:"type"`
	Value         string `json:"value,omitempty"`
	RequestPath   string `json:"request_path,omitempty"`
	Lease         string `json:"lease,omitempty"`
	Token         string `json:"token,omitempty"`
	TokenAccessor string `json:"token_accessor,omitempty"`
	Namespace     string `json:"namespace,omitempty"`
}

func (s *Store) WatchKVEvents(ctx context.Context, reader io.Reader) error {
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		paths := kvEventPaths(scanner.Bytes())
		for _, logicalPath := range paths {
			s.EvictStaticLogicalPath(logicalPath)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return ctx.Err()
}

func (s *Store) EvictStaticLogicalPath(logicalPath string) int {
	if s == nil || !s.Enabled() {
		return 0
	}
	logicalPath = strings.Trim(logicalPath, "/")
	if logicalPath == "" {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var keys []string
	for pathKey, entryKey := range s.staticByPath {
		_, cachedPath, ok := splitStaticPathKey(pathKey)
		if ok && sameKVEventPath(cachedPath, logicalPath) {
			keys = append(keys, entryKey)
		}
	}
	return s.removeKeysLocked(keys)
}

type Client interface {
	TokenRenewSelf(ctx context.Context, token string, increment string) (*vaultclient.Response, error)
	LeaseRenew(ctx context.Context, token, leaseID, increment string) (*vaultclient.Response, error)
}

type CapabilityClient interface {
	CapabilitiesSelf(ctx context.Context, token, namespace string, paths []string) (*vaultclient.Response, error)
}

type MountClient interface {
	Mounts(ctx context.Context, token, namespace string) (*vaultclient.Response, error)
}

type Store struct {
	enabled         bool
	disableDynamic  bool
	staticEnabled   bool
	persistPath     string
	persistentType  string
	keepAfterImport bool
	serviceAcctPath string
	refreshInterval time.Duration
	refreshBehavior string
	client          Client
	mu              sync.Mutex
	entries         map[string]Entry
	byToken         map[string][]string
	byLease         map[string][]string
	staticByPath    map[string]string
	staticAuth      map[string]struct{}
	stop            chan struct{}
	staticStop      chan struct{}
}

type Entry struct {
	Key            string
	Response       vaultclient.Response
	Token          string
	TokenAccessor  string
	LeaseID        string
	Renewable      bool
	ExpiresAt      time.Time
	MaxExpiresAt   time.Time
	RequestPath    string
	Namespace      string
	ManagedByToken string
	CreatedAt      time.Time
}

func New(enabled bool) *Store {
	return &Store{enabled: enabled, entries: make(map[string]Entry), byToken: make(map[string][]string), byLease: make(map[string][]string), staticByPath: make(map[string]string), staticAuth: make(map[string]struct{})}
}

func NewFromConfig(cfg *config.CacheConfig, client Client) *Store {
	store := New(cfg != nil)
	store.client = client
	if cfg != nil {
		if cfg.Enabled != nil {
			store.enabled = *cfg.Enabled
		}
		store.disableDynamic = boolValue(cfg.DisableCachingDynamicSecrets)
		store.staticEnabled = boolValue(cfg.CacheStaticSecrets)
		if cfg.Path != nil {
			store.persistPath = *cfg.Path
		}
		store.persistentType = stringValue(cfg.PersistentType)
		store.serviceAcctPath = stringValue(cfg.ServiceAccountTokenFile)
		store.keepAfterImport = boolValue(cfg.KeepAfterImport)
		store.refreshInterval = durationValue(cfg.StaticSecretCapabilityRefreshInterval)
		store.refreshBehavior = stringValue(cfg.StaticSecretCapabilityRefreshBehavior)
	}
	if store.refreshInterval <= 0 {
		store.refreshInterval = 5 * time.Minute
	}
	if store.refreshBehavior == "" {
		store.refreshBehavior = "optimistic"
	}
	return store
}

func (s *Store) Enabled() bool {
	return s != nil && s.enabled
}

func (s *Store) DynamicEnabled() bool {
	return s.Enabled() && !s.disableDynamic
}

func RequestKey(method, requestPath, rawQuery string, headers http.Header, body []byte) string {
	h := sha256.New()
	h.Write([]byte(strings.ToUpper(method)))
	h.Write([]byte{0})
	h.Write([]byte(requestPath))
	h.Write([]byte{0})
	h.Write([]byte(rawQuery))
	h.Write([]byte{0})
	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, http.CanonicalHeaderKey(key))
	}
	sort.Strings(keys)
	for _, key := range keys {
		if key == "Connection" || key == "User-Agent" {
			continue
		}
		values := append([]string(nil), headers.Values(key)...)
		sort.Strings(values)
		h.Write([]byte(key))
		h.Write([]byte{':'})
		h.Write([]byte(strings.Join(values, ",")))
		h.Write([]byte{0})
	}
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Store) Get(key string) (*vaultclient.Response, bool) {
	if !s.Enabled() {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[key]
	if !ok {
		return nil, false
	}
	if entry.static() {
		return nil, false
	}
	if entry.expired(time.Now()) {
		delete(s.entries, key)
		return nil, false
	}
	resp := entry.Response
	resp.Header = entry.Response.Header.Clone()
	resp.Body = append([]byte(nil), entry.Response.Body...)
	return &resp, true
}

func (s *Store) GetStatic(ctx context.Context, requestPath, namespace, token string) (*vaultclient.Response, time.Duration, bool) {
	logicalPath := logicalVaultPath(requestPath)
	if !s.Enabled() || !s.staticEnabled || !eligibleStaticPath(logicalPath) || token == "" {
		return nil, 0, false
	}
	pathKey := staticPathKey(namespace, logicalPath)
	s.mu.Lock()
	entryKey, ok := s.staticByPath[pathKey]
	entry, entryOK := s.entries[entryKey]
	if !ok || !entryOK || entry.expired(time.Now()) {
		if ok {
			delete(s.staticByPath, pathKey)
			delete(s.entries, entryKey)
		}
		s.mu.Unlock()
		return nil, 0, false
	}
	if _, ok := s.staticAuth[staticAuthKey(token, namespace, logicalPath)]; !ok {
		s.mu.Unlock()
		if !s.authorizedStatic(ctx, token, namespace, logicalPath) {
			return nil, 0, false
		}
		s.mu.Lock()
		s.staticAuth[staticAuthKey(token, namespace, logicalPath)] = struct{}{}
		entryKey = s.staticByPath[pathKey]
		entry = s.entries[entryKey]
		if entryKey == "" || entry.expired(time.Now()) {
			delete(s.staticByPath, pathKey)
			s.mu.Unlock()
			return nil, 0, false
		}
	}
	resp := entry.Response
	resp.Header = entry.Response.Header.Clone()
	resp.Body = append([]byte(nil), entry.Response.Body...)
	age := time.Since(entry.CreatedAt)
	s.mu.Unlock()
	return &resp, age, true
}

func (s *Store) PutTokenResponse(key, requestPath string, resp vaultclient.Response) bool {
	if !s.DynamicEnabled() || !eligibleTokenPath(requestPath) {
		return false
	}
	secret, ok := parseSecret(resp.Body)
	if !ok || secret.Auth.ClientToken == "" {
		return false
	}
	entry := Entry{Key: key, Response: cloneResponse(resp), Token: secret.Auth.ClientToken, TokenAccessor: secret.Auth.Accessor, Renewable: secret.Auth.Renewable, RequestPath: requestPath}
	entry.ExpiresAt = expiration(secret.Auth.LeaseDuration)
	entry.MaxExpiresAt = maxExpiration(secret.Auth.MaxTTL)
	s.put(entry)
	return true
}

func (s *Store) PutLeaseResponse(key, requestPath, managedToken string, resp vaultclient.Response) bool {
	if !s.DynamicEnabled() || managedToken == "" {
		return false
	}
	secret, ok := parseSecret(resp.Body)
	if !ok || secret.LeaseID == "" {
		return false
	}
	entry := Entry{Key: key, Response: cloneResponse(resp), LeaseID: secret.LeaseID, Renewable: secret.Renewable, ManagedByToken: managedToken, RequestPath: requestPath}
	entry.ExpiresAt = expiration(secret.LeaseDuration)
	entry.MaxExpiresAt = maxExpiration(secret.MaxTTL)
	s.put(entry)
	return true
}

func (s *Store) PutStaticResponse(ctx context.Context, key, requestPath, namespace, token string, resp vaultclient.Response) bool {
	logicalPath := logicalVaultPath(requestPath)
	if !s.Enabled() || !s.staticEnabled || !eligibleStaticPath(logicalPath) || token == "" {
		return false
	}
	if !s.confirmKVPath(ctx, token, namespace, logicalPath) {
		return false
	}
	if !s.authorizedStatic(ctx, token, namespace, logicalPath) {
		return false
	}
	entry := Entry{Key: key, Response: cloneResponse(resp), RequestPath: requestPath, Namespace: namespace}
	s.put(entry)
	s.mu.Lock()
	s.staticByPath[staticPathKey(namespace, logicalPath)] = key
	s.staticAuth[staticAuthKey(token, namespace, logicalPath)] = struct{}{}
	s.mu.Unlock()
	return true
}

func (s *Store) StartRenewal(ctx context.Context, interval time.Duration) {
	if s == nil || !s.Enabled() {
		return
	}
	if interval <= 0 {
		interval = time.Minute
	}
	s.mu.Lock()
	if s.stop != nil {
		s.mu.Unlock()
		return
	}
	stop := make(chan struct{})
	s.stop = stop
	s.mu.Unlock()
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stop:
				return
			case <-ticker.C:
				s.renew(ctx)
			}
		}
	}()
}

func (s *Store) StopRenewal() {
	if s == nil {
		return
	}
	s.mu.Lock()
	stop := s.stop
	s.stop = nil
	s.mu.Unlock()
	if stop != nil {
		close(stop)
	}
}

func (s *Store) StartStaticCapabilityRefresh(ctx context.Context) {
	if s == nil || !s.Enabled() || !s.staticEnabled || s.refreshInterval <= 0 {
		return
	}
	s.mu.Lock()
	if s.staticStop != nil {
		s.mu.Unlock()
		return
	}
	stop := make(chan struct{})
	s.staticStop = stop
	interval := s.refreshInterval
	s.mu.Unlock()
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stop:
				return
			case <-ticker.C:
				s.RefreshStaticCapabilities(ctx)
			}
		}
	}()
}

func (s *Store) StopStaticCapabilityRefresh() {
	if s == nil {
		return
	}
	s.mu.Lock()
	stop := s.staticStop
	s.staticStop = nil
	s.mu.Unlock()
	if stop != nil {
		close(stop)
	}
}

func (s *Store) RefreshStaticCapabilities(ctx context.Context) {
	if s == nil || !s.Enabled() || !s.staticEnabled {
		return
	}
	capabilityClient, ok := s.client.(CapabilityClient)
	if !ok {
		return
	}
	s.mu.Lock()
	keys := make([]string, 0, len(s.staticAuth))
	for key := range s.staticAuth {
		keys = append(keys, key)
	}
	s.mu.Unlock()
	for _, key := range keys {
		token, namespace, logicalPath, ok := splitStaticAuthKey(key)
		if !ok {
			continue
		}
		resp, err := capabilityClient.CapabilitiesSelf(ctx, token, namespace, []string{logicalPath})
		remove := false
		switch {
		case err != nil || resp == nil:
			remove = s.refreshBehavior == "pessimistic"
		case resp.StatusCode == http.StatusForbidden:
			remove = true
		case resp.StatusCode >= http.StatusBadRequest:
			remove = s.refreshBehavior == "pessimistic"
		default:
			remove = !hasReadCapability(resp.Body, logicalPath)
		}
		if remove {
			s.mu.Lock()
			delete(s.staticAuth, key)
			s.mu.Unlock()
		}
	}
}

func (s *Store) Clear(req ClearRequest) int {
	if s == nil || !s.enabled {
		return 0
	}
	req = normalizeClearRequest(req)
	s.mu.Lock()
	defer s.mu.Unlock()
	switch req.Type {
	case "all":
		removed := len(s.entries)
		s.entries = make(map[string]Entry)
		s.byToken = make(map[string][]string)
		s.byLease = make(map[string][]string)
		s.staticByPath = make(map[string]string)
		s.staticAuth = make(map[string]struct{})
		return removed
	case "lease":
		return s.removeKeysLocked(s.byLease[req.Lease])
	case "token":
		return s.removeKeysLocked(s.byToken[req.Token])
	case "token_accessor":
		var keys []string
		for key, entry := range s.entries {
			if entry.TokenAccessor == req.TokenAccessor {
				keys = append(keys, key)
			}
		}
		return s.removeKeysLocked(keys)
	case "request_path":
		var keys []string
		for key, entry := range s.entries {
			if entry.RequestPath == req.RequestPath && (req.Namespace == "" || entry.Namespace == req.Namespace) {
				keys = append(keys, key)
			}
		}
		return s.removeKeysLocked(keys)
	default:
		return 0
	}
}

func normalizeClearRequest(req ClearRequest) ClearRequest {
	if req.Value == "" {
		return req
	}
	switch req.Type {
	case "request_path":
		if req.RequestPath == "" {
			req.RequestPath = req.Value
		}
	case "lease":
		if req.Lease == "" {
			req.Lease = req.Value
		}
	case "token":
		if req.Token == "" {
			req.Token = req.Value
		}
	case "token_accessor":
		if req.TokenAccessor == "" {
			req.TokenAccessor = req.Value
		}
	}
	return req
}

func (s *Store) EvictRevocation(requestPath string, body []byte) int {
	var payload map[string]string
	_ = json.Unmarshal(body, &payload)
	if strings.Contains(requestPath, "/auth/token/revoke") {
		return s.Clear(ClearRequest{Type: "token", Token: payload["token"]})
	}
	if strings.Contains(requestPath, "/sys/leases/revoke") {
		return s.Clear(ClearRequest{Type: "lease", Lease: payload["lease_id"]})
	}
	return 0
}

func (s *Store) EvictStaticMutation(method, requestPath, namespace string) int {
	if method == http.MethodGet || method == http.MethodHead {
		return 0
	}
	logicalPath := staticMutationDataPath(logicalVaultPath(requestPath))
	if !eligibleStaticPath(logicalPath) {
		return 0
	}
	return s.EvictStaticLogicalPath(logicalPath)
}

func (s *Store) SavePersistent(key []byte) error {
	if s == nil || s.persistPath == "" {
		return nil
	}
	if s.persistentType == "kubernetes" {
		return s.saveVaultPersistent(key)
	}
	s.mu.Lock()
	entries := make([]Entry, 0, len(s.entries))
	for _, entry := range s.entries {
		entries = append(entries, entry)
	}
	s.mu.Unlock()
	data, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	encrypted, err := seal(key, data)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.persistPath), 0o700); err != nil {
		return err
	}
	return os.WriteFile(s.persistPath, encrypted, 0o600)
}

func (s *Store) RestorePersistent(key []byte, autoAuthTokenValid bool) error {
	if s == nil || s.persistPath == "" {
		return nil
	}
	if s.persistentType == "kubernetes" {
		return s.restoreVaultPersistent(autoAuthTokenValid)
	}
	data, err := os.ReadFile(s.persistPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !autoAuthTokenValid {
		if !s.keepAfterImport {
			_ = os.Remove(s.persistPath)
		}
		return nil
	}
	plaintext, err := open(key, data)
	if err != nil {
		return err
	}
	var entries []Entry
	if err := json.Unmarshal(plaintext, &entries); err != nil {
		return err
	}
	s.mu.Lock()
	for _, entry := range entries {
		s.entries[entry.Key] = entry
		if entry.Token != "" {
			s.byToken[entry.Token] = append(s.byToken[entry.Token], entry.Key)
		}
		if entry.LeaseID != "" {
			s.byLease[entry.LeaseID] = append(s.byLease[entry.LeaseID], entry.Key)
		}
	}
	s.mu.Unlock()
	if !s.keepAfterImport {
		_ = os.Remove(s.persistPath)
	}
	return nil
}

func (s *Store) put(entry Entry) {
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries[entry.Key] = entry
	if entry.Token != "" {
		s.byToken[entry.Token] = append(s.byToken[entry.Token], entry.Key)
	}
	if entry.LeaseID != "" {
		s.byLease[entry.LeaseID] = append(s.byLease[entry.LeaseID], entry.Key)
	}
}

func (s *Store) renew(ctx context.Context) {
	if s.client == nil {
		return
	}
	s.mu.Lock()
	entries := make([]Entry, 0, len(s.entries))
	for _, entry := range s.entries {
		if entry.expired(time.Now()) {
			delete(s.entries, entry.Key)
			continue
		}
		if entry.Renewable {
			entries = append(entries, entry)
		}
	}
	s.mu.Unlock()
	for _, entry := range entries {
		var resp *vaultclient.Response
		var err error
		if entry.Token != "" {
			resp, err = s.client.TokenRenewSelf(ctx, entry.Token, "")
		} else if entry.LeaseID != "" {
			resp, err = s.client.LeaseRenew(ctx, entry.ManagedByToken, entry.LeaseID, "")
		}
		if err != nil || resp == nil || resp.StatusCode >= 400 {
			s.Clear(clearForEntry(entry))
			continue
		}
		s.updateRenewedEntry(entry, resp.Body)
	}
}

func (s *Store) authorizedStatic(ctx context.Context, token, namespace, requestPath string) bool {
	capabilityClient, ok := s.client.(CapabilityClient)
	if !ok {
		return false
	}
	resp, err := capabilityClient.CapabilitiesSelf(ctx, token, namespace, []string{requestPath})
	if err != nil || resp == nil || resp.StatusCode >= 400 {
		return false
	}
	return hasReadCapability(resp.Body, requestPath)
}

func (s *Store) confirmKVPath(ctx context.Context, token, namespace, logicalPath string) bool {
	mountClient, ok := s.client.(MountClient)
	if !ok {
		return false
	}
	resp, err := mountClient.Mounts(ctx, token, namespace)
	if err != nil || resp == nil || resp.StatusCode >= 400 {
		return false
	}
	return isKVMountPath(resp.Body, logicalPath)
}

func (s *Store) updateRenewedEntry(entry Entry, body []byte) {
	secret, ok := parseSecret(body)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.entries[entry.Key]
	if !ok {
		return
	}
	if entry.Token != "" {
		current.Renewable = secret.Auth.Renewable
		if secret.Auth.LeaseDuration > 0 {
			current.ExpiresAt = expiration(secret.Auth.LeaseDuration)
		}
	} else if entry.LeaseID != "" {
		current.Renewable = secret.Renewable
		if secret.LeaseDuration > 0 {
			current.ExpiresAt = expiration(secret.LeaseDuration)
		}
	}
	s.entries[entry.Key] = current
}

func (s *Store) removeKeysLocked(keys []string) int {
	removed := 0
	for _, key := range keys {
		if entry, ok := s.entries[key]; ok {
			delete(s.entries, key)
			if entry.static() {
				logicalPath := logicalVaultPath(entry.RequestPath)
				delete(s.staticByPath, staticPathKey(entry.Namespace, logicalPath))
				s.removeStaticAuthLocked(entry.Namespace, logicalPath)
			}
			removed++
		}
	}
	return removed
}

func (s *Store) removeStaticAuthLocked(namespace, logicalPath string) {
	suffix := "\x00" + staticPathKey(namespace, logicalPath)
	for key := range s.staticAuth {
		if strings.HasSuffix(key, suffix) {
			delete(s.staticAuth, key)
		}
	}
}

func (e Entry) static() bool {
	return e.Token == "" && e.TokenAccessor == "" && e.LeaseID == "" && eligibleStaticPath(logicalVaultPath(e.RequestPath))
}

func staticPathKey(namespace, logicalPath string) string {
	return strings.Trim(namespace, "/") + "\x00" + strings.Trim(logicalPath, "/")
}

func splitStaticPathKey(key string) (string, string, bool) {
	parts := strings.SplitN(key, "\x00", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func staticAuthKey(token, namespace, logicalPath string) string {
	return token + "\x00" + staticPathKey(namespace, logicalPath)
}

func kvEventPaths(line []byte) []string {
	trimmed := strings.TrimSpace(string(line))
	trimmed = strings.TrimPrefix(trimmed, "data:")
	trimmed = strings.TrimSpace(trimmed)
	if trimmed == "" || trimmed == "[DONE]" {
		return nil
	}
	var payload any
	if err := json.Unmarshal([]byte(trimmed), &payload); err != nil {
		return nil
	}
	paths := map[string]struct{}{}
	collectEventPaths(payload, paths)
	out := make([]string, 0, len(paths))
	for path := range paths {
		out = append(out, path)
	}
	return out
}

func collectEventPaths(value any, paths map[string]struct{}) {
	switch v := value.(type) {
	case map[string]any:
		for key, nested := range v {
			if key == "path" || key == "secret_path" || key == "data_path" || key == "metadata_path" {
				if path, ok := nested.(string); ok {
					paths[strings.Trim(path, "/")] = struct{}{}
				}
				continue
			}
			collectEventPaths(nested, paths)
		}
	case []any:
		for _, nested := range v {
			collectEventPaths(nested, paths)
		}
	}
}

func sameKVEventPath(cachedPath, eventPath string) bool {
	cachedPath = normalizeKVDataPath(cachedPath)
	eventPath = normalizeKVDataPath(eventPath)
	return cachedPath != "" && cachedPath == eventPath
}

func staticMutationDataPath(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) >= 3 {
		switch parts[1] {
		case "metadata", "delete", "destroy", "undelete":
			parts[1] = "data"
		}
	}
	return strings.Join(parts, "/")
}

func normalizeKVDataPath(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) >= 3 && (parts[1] == "data" || parts[1] == "metadata") {
		parts[1] = "data"
	}
	return strings.Join(parts, "/")
}

func splitStaticAuthKey(key string) (string, string, string, bool) {
	parts := strings.SplitN(key, "\x00", 3)
	if len(parts) != 3 {
		return "", "", "", false
	}
	return parts[0], parts[1], parts[2], true
}

func durationValue(v *time.Duration) time.Duration {
	if v == nil {
		return 0
	}
	return *v
}

func stringValue(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}

func eligibleTokenPath(requestPath string) bool {
	return strings.Contains(requestPath, "/auth/token/create") || strings.Contains(requestPath, "/auth/token/create-orphan")
}

func eligibleStaticPath(logicalPath string) bool {
	parts := strings.Split(strings.Trim(logicalPath, "/"), "/")
	if len(parts) < 2 {
		return false
	}
	switch parts[0] {
	case "auth", "sys", "database", "pki", "transit", "identity", "cubbyhole":
		return false
	}
	for _, part := range parts[1:] {
		switch part {
		case "creds", "issue", "sign", "encrypt", "decrypt", "rewrap", "datakey":
			return false
		}
	}
	if len(parts) >= 3 && parts[1] == "data" {
		return true
	}
	return len(parts) >= 2
}

func (e Entry) expired(now time.Time) bool {
	return (!e.ExpiresAt.IsZero() && now.After(e.ExpiresAt)) || (!e.MaxExpiresAt.IsZero() && now.After(e.MaxExpiresAt))
}

type mountInfo struct {
	Type    string            `json:"type"`
	Options map[string]string `json:"options"`
}

func isKVMountPath(body []byte, logicalPath string) bool {
	var response struct {
		Data map[string]mountInfo `json:"data"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		return false
	}
	logicalPath = strings.Trim(logicalPath, "/")
	bestMount := ""
	var best mountInfo
	for mount, info := range response.Data {
		mount = strings.Trim(mount, "/")
		if info.Type != "kv" || !strings.HasPrefix(logicalPath+"/", mount+"/") {
			continue
		}
		if len(mount) > len(bestMount) {
			bestMount = mount
			best = info
		}
	}
	if bestMount == "" {
		return false
	}
	remainder := strings.TrimPrefix(logicalPath, bestMount)
	remainder = strings.Trim(remainder, "/")
	if best.Options["version"] == "2" {
		return strings.HasPrefix(remainder, "data/") && len(remainder) > len("data/")
	}
	return remainder != ""
}

func logicalVaultPath(requestPath string) string {
	trimmed := strings.Trim(requestPath, "/")
	if strings.HasPrefix(trimmed, "v1/") {
		return strings.TrimPrefix(trimmed, "v1/")
	}
	return trimmed
}

func expiration(seconds int) time.Time {
	if seconds <= 0 {
		return time.Time{}
	}
	return time.Now().Add(time.Duration(seconds) * time.Second)
}

func maxExpiration(seconds int) time.Time {
	return expiration(seconds)
}

func cloneResponse(resp vaultclient.Response) vaultclient.Response {
	resp.Header = resp.Header.Clone()
	resp.Body = append([]byte(nil), resp.Body...)
	return resp
}

func clearForEntry(entry Entry) ClearRequest {
	if entry.Token != "" {
		return ClearRequest{Type: "token", Token: entry.Token}
	}
	return ClearRequest{Type: "lease", Lease: entry.LeaseID}
}

type secretResponse struct {
	LeaseID       string `json:"lease_id"`
	Renewable     bool   `json:"renewable"`
	LeaseDuration int    `json:"lease_duration"`
	MaxTTL        int    `json:"max_ttl"`
	Auth          struct {
		ClientToken   string `json:"client_token"`
		Accessor      string `json:"accessor"`
		Renewable     bool   `json:"renewable"`
		LeaseDuration int    `json:"lease_duration"`
		MaxTTL        int    `json:"explicit_max_ttl"`
	} `json:"auth"`
}

func parseSecret(body []byte) (secretResponse, bool) {
	var secret secretResponse
	if err := json.Unmarshal(body, &secret); err != nil {
		return secretResponse{}, false
	}
	return secret, true
}

func hasReadCapability(body []byte, requestPath string) bool {
	var response struct {
		Capabilities []string `json:"capabilities"`
		Data         map[string]struct {
			Capabilities []string `json:"capabilities"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		return false
	}
	capabilities := response.Capabilities
	if entry, ok := response.Data[requestPath]; ok {
		capabilities = entry.Capabilities
	}
	for _, capability := range capabilities {
		switch capability {
		case "read", "sudo":
			return true
		}
	}
	return false
}

func boolValue(v *bool) bool {
	return v != nil && *v
}

func seal(key []byte, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(normalizeKey(key))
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
	return append(nonce, gcm.Seal(nil, nonce, plaintext, nil)...), nil
}

func open(key []byte, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(normalizeKey(key))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < gcm.NonceSize() {
		return nil, io.ErrUnexpectedEOF
	}
	nonce := ciphertext[:gcm.NonceSize()]
	return gcm.Open(nil, nonce, ciphertext[gcm.NonceSize():], nil)
}

func normalizeKey(key []byte) []byte {
	sum := sha256.Sum256(key)
	return sum[:]
}
