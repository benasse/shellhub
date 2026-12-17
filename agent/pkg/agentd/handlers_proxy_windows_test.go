package agentd

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/labstack/echo/v5"
	"github.com/shellhub-io/shellhub/agent/pkg/tunnel"
	"github.com/shellhub-io/shellhub/pkg/tunnelproto"
)

func TestWindowsNetworkProxyV1RefusesCONNECT(t *testing.T) {
	recorder := httptest.NewRecorder()
	ctx := echo.New().NewContext(httptest.NewRequest(http.MethodConnect, "http://127.0.0.1:65534", nil), recorder)
	if err := httpProxyHandlerV1(nil)(ctx); err != nil {
		t.Fatal(err)
	}
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("CONNECT status: %d", recorder.Code)
	}
}

type refusedProxyStream struct {
	bytes.Buffer
	closed bool
}

func (*refusedProxyStream) Read([]byte) (int, error) {
	panic("Windows proxy must not read or resolve a target")
}
func (s *refusedProxyStream) Close() error { s.closed = true; return nil }

func TestWindowsNetworkProxyV2RefusesBeforeReadingTarget(t *testing.T) {
	stream := new(refusedProxyStream)
	ctx := tunnel.NewContext(context.Background(), stream)
	if err := httpProxyHandlerV2(nil)(ctx, stream); err != nil {
		t.Fatal(err)
	}
	var reply tunnelproto.Reply
	if err := json.Unmarshal(stream.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	if reply.Error == "" || reply.Status == tunnelproto.StatusOK || !stream.closed {
		t.Fatalf("proxy was not refused: %+v, closed=%v", reply, stream.closed)
	}
}

func TestWindowsRequiresHTTPS(t *testing.T) {
	for _, address := range []string{"http://localhost:80", "http://example.test", "https://user:password@example.test", "ftp://example.test", "example.test"} {
		if err := validateWindowsHTTPS(address); err == nil {
			t.Fatalf("accepted insecure address %q", address)
		}
	}
	if err := validateWindowsHTTPS("https://example.test:443"); err != nil {
		t.Fatal(err)
	}
}
