package runtime

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/thelonelyghost/vault-proxy/internal/config"
)

type LogConfig struct {
	Level            string
	Format           string
	FilePath         string
	RotationDuration time.Duration
	RotationBytes    int
	MaxFiles         int
}

func normalizeLogConfig(cfg *config.LoggingConfig) (LogConfig, error) {
	out := LogConfig{Level: "info", Format: "standard", RotationDuration: 24 * time.Hour}
	if cfg == nil {
		return out, nil
	}
	if cfg.Level != nil {
		out.Level = *cfg.Level
	}
	if cfg.Format != nil {
		out.Format = *cfg.Format
	}
	if cfg.FilePath != nil && *cfg.FilePath != "" {
		abs, err := normalizeLogFilePath(*cfg.FilePath)
		if err != nil {
			return LogConfig{}, fmt.Errorf("normalize log file path: %w", err)
		}
		out.FilePath = abs
	}
	if cfg.RotationDuration != nil {
		out.RotationDuration = *cfg.RotationDuration
	}
	if cfg.RotationBytes != nil {
		out.RotationBytes = *cfg.RotationBytes
	}
	if cfg.MaxFiles != nil {
		out.MaxFiles = *cfg.MaxFiles
	}
	return out, nil
}

func normalizeLogFilePath(value string) (string, error) {
	abs, err := filepath.Abs(value)
	if err != nil {
		return "", err
	}
	if strings.HasSuffix(value, string(os.PathSeparator)) {
		return filepath.Join(abs, "proxy.log"), nil
	}
	if info, err := os.Stat(abs); err == nil && info.IsDir() {
		return filepath.Join(abs, "proxy.log"), nil
	}
	if filepath.Ext(abs) == "" {
		abs += ".log"
	}
	return abs, nil
}

type runtimeLogger struct {
	config LogConfig
	writer io.WriteCloser
	mu     sync.Mutex
}

func newRuntimeLogger(config LogConfig) (*runtimeLogger, error) {
	logger := &runtimeLogger{config: config}
	if config.FilePath == "" {
		return logger, nil
	}
	writer, err := newRotatingLogWriter(config)
	if err != nil {
		return nil, err
	}
	logger.writer = writer
	return logger, nil
}

func (l *runtimeLogger) Infof(format string, args ...any) {
	l.logf("info", format, args...)
}

func (l *runtimeLogger) Errorf(format string, args ...any) {
	l.logf("error", format, args...)
}

func (l *runtimeLogger) logf(level, format string, args ...any) {
	if l == nil || l.writer == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	line := l.format(level, fmt.Sprintf(format, args...))
	_, _ = l.writer.Write([]byte(line))
}

func (l *runtimeLogger) Close() error {
	if l == nil || l.writer == nil {
		return nil
	}
	return l.writer.Close()
}

func (l *runtimeLogger) format(level, message string) string {
	if l.config.Format == "json" {
		data, err := json.Marshal(map[string]string{"level": level, "message": message})
		if err == nil {
			return string(data) + "\n"
		}
	}
	return fmt.Sprintf("%s [%s] %s\n", time.Now().Format(time.RFC3339), level, message)
}

type rotatingLogWriter struct {
	config    LogConfig
	now       func() time.Time
	file      *os.File
	openedAt  time.Time
	size      int64
	lastStamp string
	stampSeq  int
	mu        sync.Mutex
}

func newRotatingLogWriter(config LogConfig) (*rotatingLogWriter, error) {
	w := &rotatingLogWriter{config: config, now: time.Now}
	if err := w.open(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *rotatingLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.shouldRotate(len(p)) {
		if err := w.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingLogWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

func (w *rotatingLogWriter) shouldRotate(incoming int) bool {
	if w.file == nil {
		return false
	}
	if w.config.RotationDuration > 0 && !w.openedAt.IsZero() && !w.now().Before(w.openedAt.Add(w.config.RotationDuration)) {
		return true
	}
	return w.config.RotationBytes > 0 && w.size > 0 && w.size+int64(incoming) > int64(w.config.RotationBytes)
}

func (w *rotatingLogWriter) rotate() error {
	if w.file != nil {
		if err := w.file.Close(); err != nil {
			return err
		}
		archive := w.archivePath()
		if w.config.MaxFiles == -1 {
			_ = os.Remove(w.config.FilePath)
		} else if err := os.Rename(w.config.FilePath, archive); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err := w.enforceRetention(); err != nil {
		return err
	}
	return w.open()
}

func (w *rotatingLogWriter) open() error {
	if err := os.MkdirAll(filepath.Dir(w.config.FilePath), 0o700); err != nil {
		return err
	}
	file, err := os.OpenFile(w.config.FilePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return err
	}
	w.file = file
	w.size = info.Size()
	w.openedAt = w.now()
	return nil
}

func (w *rotatingLogWriter) archivePath() string {
	dir := filepath.Dir(w.config.FilePath)
	ext := filepath.Ext(w.config.FilePath)
	base := strings.TrimSuffix(filepath.Base(w.config.FilePath), ext)
	stamp := w.now().Format("2006-01-02T15-04-05")
	if stamp == w.lastStamp {
		w.stampSeq++
	} else {
		w.lastStamp = stamp
		w.stampSeq = 0
	}
	if w.stampSeq > 0 {
		stamp = fmt.Sprintf("%s-%d", stamp, w.stampSeq)
	}
	return filepath.Join(dir, fmt.Sprintf("%s-%s%s", base, stamp, ext))
}

func (w *rotatingLogWriter) enforceRetention() error {
	if w.config.MaxFiles <= 0 {
		return nil
	}
	pattern := archiveGlob(w.config.FilePath)
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return err
	}
	if len(matches) <= w.config.MaxFiles {
		return nil
	}
	sort.Strings(matches)
	remove := len(matches) - w.config.MaxFiles
	for _, match := range matches[:remove] {
		if err := os.Remove(match); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func archiveGlob(path string) string {
	dir := filepath.Dir(path)
	ext := filepath.Ext(path)
	base := strings.TrimSuffix(filepath.Base(path), ext)
	return filepath.Join(dir, base+"-*"+ext)
}
