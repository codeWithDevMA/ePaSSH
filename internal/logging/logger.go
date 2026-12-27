package logging

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Logger writes Laravel-style structured lines to both stderr and an optional log file
// (e.g. /var/log/epassh/epassh.log).
type Logger struct {
	mu     sync.Mutex
	file   *os.File
	logger *log.Logger
}

func Open(logPath string) (*Logger, error) {
	p := strings.TrimSpace(logPath)
	var writers []io.Writer
	writers = append(writers, os.Stderr)

	var f *os.File
	if p != "" {
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			return nil, fmt.Errorf("create log dir: %w", err)
		}
		opened, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
		if err != nil {
			return nil, fmt.Errorf("open log file %s: %w", p, err)
		}
		f = opened
		writers = append(writers, f)
	}

	mw := io.MultiWriter(writers...)
	return &Logger{
		file:   f,
		logger: log.New(mw, "", log.Ldate|log.Ltime|log.Lmicroseconds),
	}, nil
}

func (l *Logger) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	return l.file.Close()
}

func (l *Logger) Info(tag, msg string, kv ...any) {
	l.write("INFO", tag, msg, kv...)
}

func (l *Logger) Warn(tag, msg string, kv ...any) {
	l.write("WARNING", tag, msg, kv...)
}

func (l *Logger) Error(tag, msg string, kv ...any) {
	l.write("ERROR", tag, msg, kv...)
}

func (l *Logger) StdLogger() *log.Logger {
	if l == nil || l.logger == nil {
		return log.Default()
	}
	return l.logger
}

func (l *Logger) write(level, tag, msg string, kv ...any) {
	if l == nil || l.logger == nil {
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[%s] [%s] %s", level, tag, msg)
	for i := 0; i+1 < len(kv); i += 2 {
		fmt.Fprintf(&b, " %v=%v", kv[i], kv[i+1])
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.logger.Println(b.String())
}
