package main

import (
	"errors"
	"fmt"
	"testing"

	"github.com/shellhub-io/shellhub/pkg/api/client"
	"github.com/shellhub-io/shellhub/pkg/models"
)

type enrollmentStub struct {
	authStatus models.DeviceStatus
	queried    bool
	err        error
}

func (s *enrollmentStub) EnrollmentStatus() models.DeviceStatus { return s.authStatus }
func (s *enrollmentStub) DeviceStatus() (models.DeviceStatus, error) {
	s.queried = true
	return models.DeviceStatusPending, s.err
}

func TestWindowsEnrollmentUsesAuthorizationStatus(t *testing.T) {
	stub := &enrollmentStub{authStatus: models.DeviceStatusAccepted}
	status, err := windowsEnrollmentStatus(stub)
	if err != nil || status != "accepted" || stub.queried {
		t.Fatalf("status=%q err=%v queried=%v", status, err, stub.queried)
	}
}

func TestWindowsEnrollmentSupportsLegacyServer(t *testing.T) {
	for _, missing := range []error{client.ErrNotFound, fmt.Errorf("legacy route: %w", client.ErrMethodNotAllowed)} {
		stub := &enrollmentStub{err: missing}
		status, err := windowsEnrollmentStatus(stub)
		if err != nil || status != "unavailable" || !stub.queried {
			t.Fatalf("status=%q err=%v queried=%v", status, err, stub.queried)
		}
	}
}

func TestWindowsEnrollmentPreservesFailures(t *testing.T) {
	for _, failure := range []error{client.ErrUnauthorized, client.ErrForbidden, errors.New("TLS failure")} {
		_, err := windowsEnrollmentStatus(&enrollmentStub{err: failure})
		if !errors.Is(err, failure) {
			t.Fatalf("lost failure %v: %v", failure, err)
		}
	}
}

func TestWindowsEnrollmentQueriesCurrentStatus(t *testing.T) {
	status, err := windowsEnrollmentStatus(new(enrollmentStub))
	if err != nil || status != "pending" {
		t.Fatalf("status=%q err=%v", status, err)
	}
}
