package windowsservice

import (
	"fmt"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/windows/svc/eventlog"
	"os"
	"sync"
)

// RotatingLog keeps one 8 MiB backup. Its directory is protected by the installer.
type RotatingLog struct {
	mu   sync.Mutex
	path string
	file *os.File
	size int64
}

// OpenLog opens an append-only log with one rotating backup.
func OpenLog(path string) (*RotatingLog, error) { r := &RotatingLog{path: path}; return r, r.open() }
func (r *RotatingLog) open() error {
	f, e := os.OpenFile(r.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	info, e := f.Stat()
	if e != nil {
		f.Close()
		return e
	}
	r.file = f
	r.size = info.Size()
	return nil
}

// Write appends data and rotates the log when it exceeds 8 MiB.
func (r *RotatingLog) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.file == nil {
		return 0, os.ErrClosed
	}
	if r.size+int64(len(p)) > 8*1024*1024 {
		if e := r.file.Close(); e != nil {
			return 0, e
		}
		r.file = nil
		if e := os.Remove(r.path + ".1"); e != nil && !os.IsNotExist(e) {
			return 0, e
		}
		if e := os.Rename(r.path, r.path+".1"); e != nil {
			return 0, e
		}
		if e := r.open(); e != nil {
			return 0, e
		}
	}
	n, e := r.file.Write(p)
	r.size += int64(n)
	return n, e
}

// Close closes the active log file.
func (r *RotatingLog) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.file == nil {
		return nil
	}
	e := r.file.Close()
	r.file = nil
	return e
}

// EventHook forwards agent log entries to the Windows event log.
type EventHook struct{ Log *eventlog.Log }

// Levels returns the log levels forwarded to the Windows event log.
func (h EventHook) Levels() []logrus.Level {
	return []logrus.Level{logrus.PanicLevel, logrus.FatalLevel, logrus.ErrorLevel, logrus.WarnLevel, logrus.InfoLevel}
}

// Fire writes a bounded log entry with the corresponding Windows event severity.
func (h EventHook) Fire(entry *logrus.Entry) error {
	text, e := entry.String()
	if e != nil {
		return e
	}
	r := []rune(text)
	if len(r) > 8000 {
		text = string(r[:8000]) + "…"
	}
	switch entry.Level {
	case logrus.PanicLevel, logrus.FatalLevel, logrus.ErrorLevel:
		return h.Log.Error(3, text)
	case logrus.WarnLevel:
		return h.Log.Warning(2, text)
	default:
		return h.Log.Info(1, text)
	}
}

// ConfigureLogging enables file and event logging and returns a cleanup function.
func ConfigureLogging(source, path string) (func(), error) {
	events, e := eventlog.Open(source)
	if e != nil {
		return nil, fmt.Errorf("open Windows event source: %w", e)
	}
	file, e := OpenLog(path)
	if e != nil {
		events.Close()
		return nil, e
	}
	logrus.SetOutput(file)
	logrus.AddHook(EventHook{events})
	return func() { file.Close(); events.Close() }, nil
}
