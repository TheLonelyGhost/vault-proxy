package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/thelonelyghost/vault-proxy/internal/autoauth"
	"github.com/thelonelyghost/vault-proxy/internal/cache"
	"github.com/thelonelyghost/vault-proxy/internal/config"
	"github.com/thelonelyghost/vault-proxy/internal/listener"
	"github.com/thelonelyghost/vault-proxy/internal/metrics"
	"github.com/thelonelyghost/vault-proxy/internal/proxy"
	"github.com/thelonelyghost/vault-proxy/internal/signal"
	tokensink "github.com/thelonelyghost/vault-proxy/internal/sink"
	"github.com/thelonelyghost/vault-proxy/internal/vaultclient"
)

type Options struct {
	ConfigPaths []string
	Overrides   config.Overrides
	Stdout      io.Writer
	Stderr      io.Writer
}

type kvEventClient interface {
	KVEvents(ctx context.Context, token string) (io.ReadCloser, error)
}

type Runtime struct {
	ctx          context.Context
	cancel       context.CancelFunc
	options      Options
	config       *config.Config
	vaultClient  *vaultclient.Client
	metrics      *metrics.Counters
	cache        *cache.Store
	autoAuth     *autoauth.Runner
	tokenStore   *autoauth.TokenStore
	servers      []*listener.Server
	pidFile      string
	logLevel     string
	logConfig    LogConfig
	logger       *runtimeLogger
	stopSignals  func()
	mu           sync.Mutex
	started      bool
	cacheStarted bool
}

func Run(ctx context.Context, args []string, stdout io.Writer, stderr io.Writer) int {
	cli, err := config.ParseFlags(args, stderr)
	if err != nil {
		if errors.Is(err, config.ErrMissingConfig) {
			_, _ = fmt.Fprintln(stderr, err.Error())
		}
		return 2
	}
	rt, err := New(ctx, Options{ConfigPaths: cli.ConfigPaths, Overrides: cli.Overrides, Stdout: stdout, Stderr: stderr})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "configuration error: %v\n", err)
		return 2
	}
	if err := rt.Start(); err != nil {
		_, _ = fmt.Fprintf(stderr, "start error: %v\n", err)
		return 1
	}
	<-rt.ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := rt.Shutdown(shutdownCtx); err != nil {
		_, _ = fmt.Fprintf(stderr, "shutdown error: %v\n", err)
		return 1
	}
	return 0
}

func New(ctx context.Context, options Options) (*Runtime, error) {
	if options.Stdout == nil {
		options.Stdout = io.Discard
	}
	if options.Stderr == nil {
		options.Stderr = io.Discard
	}
	cfg, err := config.Load(options.ConfigPaths, os.LookupEnv, options.Overrides)
	if err != nil {
		return nil, err
	}
	client, err := vaultclient.NewFromConfig(cfg.Vault)
	if err != nil {
		return nil, err
	}
	runtimeCtx, cancel := context.WithCancel(ctx)
	rt := &Runtime{
		ctx:         runtimeCtx,
		cancel:      cancel,
		options:     options,
		config:      cfg,
		vaultClient: client,
		metrics:     &metrics.Counters{},
		cache:       cache.NewFromConfig(cfg.Cache, client),
		tokenStore:  &autoauth.TokenStore{},
	}
	if cfg.AutoAuth != nil && len(cfg.AutoAuth.Methods) > 0 {
		sinks, err := buildSinks(cfg.AutoAuth.Sinks, client)
		if err != nil {
			cancel()
			return nil, err
		}
		runner, err := autoauth.NewRunner(autoauth.Options{Client: client, Store: rt.tokenStore, Config: cfg.AutoAuth, Sinks: sinks, Metrics: rt.metrics})
		if err != nil {
			cancel()
			return nil, err
		}
		rt.autoAuth = runner
	}
	if cfg.PIDFile != nil {
		rt.pidFile = *cfg.PIDFile
	}
	if cfg.Logging != nil && cfg.Logging.Level != nil {
		rt.logLevel = *cfg.Logging.Level
	}
	logConfig, err := normalizeLogConfig(cfg.Logging)
	if err != nil {
		cancel()
		return nil, err
	}
	logger, err := newRuntimeLogger(logConfig)
	if err != nil {
		cancel()
		return nil, err
	}
	rt.logConfig = logConfig
	rt.logLevel = logConfig.Level
	rt.logger = logger
	return rt, nil
}

func (r *Runtime) Start() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.started {
		return nil
	}
	if err := r.writePID(); err != nil {
		return err
	}
	if r.autoAuth != nil && boolValue(r.config.ExitAfterAuth) {
		if _, err := r.autoAuth.AuthenticateOnce(r.ctx); err != nil {
			_ = r.removePID()
			return err
		}
		r.cancel()
		_ = r.removePID()
		r.started = true
		return nil
	}
	if err := r.startListenersLocked(); err != nil {
		_ = r.removePID()
		return err
	}
	r.startCacheLifecycleLocked()
	r.startAutoAuthLocked()
	r.stopSignals = signal.Notify(r.ctx, signal.Handlers{Shutdown: r.cancel, Reload: func() { _ = r.Reload() }, Profile: func() { _ = r.Profile() }})
	r.started = true
	r.logger.Infof("vault-proxy started with %d listener(s)", len(r.servers))
	r.writeStartupSummary()
	return nil
}

func buildSinks(configs []config.SinkConfig, wrapper tokensink.Wrapper) ([]autoauth.Sink, error) {
	sinks := make([]autoauth.Sink, 0, len(configs))
	for _, sinkConfig := range configs {
		switch sinkConfig.Type {
		case "file":
			s, err := tokensink.NewFileSink(sinkConfig, wrapper)
			if err != nil {
				return nil, err
			}
			sinks = append(sinks, s)
		default:
			return nil, fmt.Errorf("unsupported sink type %q", sinkConfig.Type)
		}
	}
	return sinks, nil
}

func (r *Runtime) startCacheLifecycleLocked() {
	if r.cache == nil || !r.cache.Enabled() || r.cacheStarted {
		return
	}
	if key := r.cacheKey(); len(key) > 0 {
		valid := r.autoAuthTokenValid(r.ctx, r.tokenStore.Token())
		if err := r.cache.RestorePersistent(key, valid); err != nil && r.cacheExitOnErr() {
			r.cancel()
		}
	}
	r.cache.StartRenewal(r.ctx, time.Minute)
	r.cache.StartStaticCapabilityRefresh(r.ctx)
	r.startKVEventSubscriberLocked()
	r.cacheStarted = true
}

func (r *Runtime) startKVEventSubscriberLocked() {
	if r.cache == nil || r.autoAuth == nil || r.config == nil || r.config.Cache == nil || !boolValue(r.config.Cache.CacheStaticSecrets) || r.tokenStore == nil {
		return
	}
	client, ok := any(r.vaultClient).(kvEventClient)
	if !ok {
		return
	}
	go func() {
		for {
			select {
			case <-r.ctx.Done():
				return
			default:
			}
			token := r.tokenStore.Token()
			if token == "" {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			stream, err := client.KVEvents(r.ctx, token)
			if err != nil {
				time.Sleep(time.Second)
				continue
			}
			_ = r.cache.WatchKVEvents(r.ctx, stream)
			_ = stream.Close()
			time.Sleep(time.Second)
		}
	}()
}

func (r *Runtime) startAutoAuthLocked() {
	if r.autoAuth == nil {
		return
	}
	if r.cache != nil && r.cache.Enabled() {
		go r.restorePersistentWhenTokenAvailable()
	}
	go func() {
		if err := r.autoAuth.Run(r.ctx); err != nil && !errors.Is(err, context.Canceled) {
			r.cancel()
		}
	}()
}

func (r *Runtime) restorePersistentWhenTokenAvailable() {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-ticker.C:
			key := r.cacheKey()
			if len(key) == 0 {
				continue
			}
			valid := r.autoAuthTokenValid(r.ctx, r.tokenStore.Token())
			if err := r.cache.RestorePersistent(key, valid); err != nil && r.cacheExitOnErr() {
				r.cancel()
			}
			return
		}
	}
}

func (r *Runtime) autoAuthTokenValid(ctx context.Context, token string) bool {
	if token == "" || r.vaultClient == nil {
		return false
	}
	resp, err := r.vaultClient.TokenLookup(ctx, token)
	return err == nil && resp != nil && resp.StatusCode < http.StatusBadRequest
}

func (r *Runtime) cacheExitOnErr() bool {
	return r.config != nil && r.config.Cache != nil && boolValue(r.config.Cache.ExitOnErr)
}

func (r *Runtime) Shutdown(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cancel()
	var err error
	if r.stopSignals != nil {
		r.stopSignals()
		r.stopSignals = nil
	}
	if r.cache != nil {
		r.cache.StopRenewal()
		r.cache.StopStaticCapabilityRefresh()
		if key := r.cacheKey(); len(key) > 0 {
			if saveErr := r.cache.SavePersistent(key); saveErr != nil && err == nil {
				err = saveErr
			}
		}
	}
	for _, server := range r.servers {
		if shutdownErr := server.Shutdown(ctx); shutdownErr != nil && err == nil {
			err = shutdownErr
		}
	}
	r.servers = nil
	if removeErr := r.removePID(); removeErr != nil && err == nil {
		err = removeErr
	}
	r.logger.Infof("vault-proxy stopped")
	if closeErr := r.logger.Close(); closeErr != nil && err == nil {
		err = closeErr
	}
	r.started = false
	r.cacheStarted = false
	return err
}

func (r *Runtime) cacheKey() []byte {
	if r.tokenStore == nil {
		return nil
	}
	token := r.tokenStore.Token()
	if token == "" {
		return nil
	}
	return []byte(token)
}

func (r *Runtime) Reload() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	cfg, err := config.Load(r.options.ConfigPaths, os.LookupEnv, r.options.Overrides)
	if err != nil {
		return err
	}
	r.config = cfg
	if cfg.Logging != nil && cfg.Logging.Level != nil {
		r.logLevel = *cfg.Logging.Level
	}
	logConfig, err := normalizeLogConfig(cfg.Logging)
	if err != nil {
		return err
	}
	logger, err := newRuntimeLogger(logConfig)
	if err != nil {
		return err
	}
	oldLogger := r.logger
	r.logConfig = logConfig
	r.logLevel = logConfig.Level
	r.logger = logger
	if oldLogger != nil {
		_ = oldLogger.Close()
	}
	r.logger.Infof("vault-proxy reloaded")
	for _, server := range r.servers {
		if err := server.ReloadTLS(); err != nil {
			return err
		}
	}
	return nil
}

func (r *Runtime) Profile() error {
	return nil
}

func (r *Runtime) startListenersLocked() error {
	for _, listenerConfig := range r.config.Listeners {
		server := listener.New(listenerConfig, r.handlerFor(listenerConfig)).SetErrorHandler(func(err error) {
			r.logger.Errorf("listener serve error: %v", err)
		})
		if err := server.Start(); err != nil {
			return err
		}
		r.servers = append(r.servers, server)
	}
	return nil
}

func (r *Runtime) handlerFor(listenerConfig config.ListenerConfig) *proxy.Handler {
	role := "default"
	if listenerConfig.Role != nil {
		role = *listenerConfig.Role
	}
	requireHeader := boolValue(listenerConfig.RequireRequestHeader)
	if !requireHeader && r.config.APIProxy != nil {
		requireHeader = boolValue(r.config.APIProxy.RequireRequestHeaderDefault)
	}
	useAutoAuthToken := "false"
	prependNamespace := false
	enforceConsistency := "never"
	whenInconsistent := "fail"
	if r.config.APIProxy != nil {
		if r.config.APIProxy.UseAutoAuthToken != nil {
			useAutoAuthToken = *r.config.APIProxy.UseAutoAuthToken
		}
		prependNamespace = boolValue(r.config.APIProxy.PrependConfiguredNamespace)
		if r.config.APIProxy.EnforceConsistency != nil {
			enforceConsistency = *r.config.APIProxy.EnforceConsistency
		}
		if r.config.APIProxy.WhenInconsistent != nil {
			whenInconsistent = *r.config.APIProxy.WhenInconsistent
		}
	}
	namespace := ""
	if r.config.Vault != nil && r.config.Vault.Namespace != nil {
		namespace = *r.config.Vault.Namespace
	}
	return proxy.New(proxy.Options{
		Client:                     r.vaultClient,
		Metrics:                    r.metrics,
		Cache:                      r.cache,
		AutoAuthToken:              r.tokenStore,
		UseAutoAuthToken:           useAutoAuthToken,
		Namespace:                  namespace,
		PrependConfiguredNamespace: prependNamespace,
		RequireRequestHeader:       requireHeader,
		EnforceConsistency:         enforceConsistency,
		WhenInconsistent:           whenInconsistent,
		QuitEnabled:                boolValue(listenerConfig.EnableQuit),
		MetricsOnly:                role == "metrics_only",
		Shutdown:                   r.cancel,
	})
}

func (r *Runtime) writePID() error {
	if r.pidFile == "" {
		return nil
	}
	return os.WriteFile(r.pidFile, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600)
}

func (r *Runtime) removePID() error {
	if r.pidFile == "" {
		return nil
	}
	if err := os.Remove(r.pidFile); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (r *Runtime) writeStartupSummary() {
	_, _ = fmt.Fprintf(r.options.Stdout, "vault-proxy started with %d listener(s)\n", len(r.servers))
	if r.config.Vault != nil && r.config.Vault.Address != nil {
		_, _ = fmt.Fprintf(r.options.Stdout, "vault address: %s\n", *r.config.Vault.Address)
	}
}

func boolValue(v *bool) bool {
	return v != nil && *v
}
