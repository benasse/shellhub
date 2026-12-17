package windowsservice

import (
	"context"
	"errors"
	"golang.org/x/sys/windows/svc"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWindowsServiceLifecycle(t *testing.T) {
	requests := make(chan svc.ChangeRequest, 4)
	changes := make(chan svc.Status, 8)
	done := make(chan uint32, 1)
	h := Handler{Run: func(ctx context.Context, ready func()) error { ready(); <-ctx.Done(); return ctx.Err() }}
	go func() { _, code := h.Execute(nil, requests, changes); done <- code }()
	next := func(want svc.State) {
		t.Helper()
		select {
		case status := <-changes:
			if status.State != want {
				t.Fatalf("state=%v want=%v", status.State, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("SCM status timeout")
		}
	}
	next(svc.StartPending)
	next(svc.Running)
	requests <- svc.ChangeRequest{Cmd: svc.Interrogate}
	next(svc.Running)
	requests <- svc.ChangeRequest{Cmd: svc.Stop}
	next(svc.StopPending)
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("normal stop code=%d", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stop timed out")
	}
}
func TestWindowsServiceFailuresTriggerRecovery(t *testing.T) {
	for _, failure := range []error{nil, errors.New("preflight failed")} {
		h := Handler{Run: func(context.Context, func()) error { return failure }}
		specific, code := h.Execute(nil, make(chan svc.ChangeRequest), make(chan svc.Status, 4))
		if !specific || code != 1 {
			t.Fatalf("unexpected return did not fail: %v %d", specific, code)
		}
	}
}
func TestWindowsServiceLogRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.log")
	log, e := OpenLog(path)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = log.Write(make([]byte, 8*1024*1024)); e != nil {
		t.Fatal(e)
	}
	if _, e = log.Write([]byte("new record")); e != nil {
		t.Fatal(e)
	}
	if e = log.Close(); e != nil {
		t.Fatal(e)
	}
	previous, e := os.Stat(path + ".1")
	if e != nil || previous.Size() != 8*1024*1024 {
		t.Fatalf("backup: %v %v", previous, e)
	}
	current, e := os.ReadFile(path)
	if e != nil || string(current) != "new record" {
		t.Fatalf("current: %q %v", current, e)
	}
}
