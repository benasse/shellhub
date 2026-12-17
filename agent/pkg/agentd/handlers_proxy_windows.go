package agentd

import (
	"errors"
	"io"
	"net/http"

	"github.com/labstack/echo/v5"
	"github.com/shellhub-io/shellhub/agent/pkg/tunnel"
)

// These routes are not registered by WindowsHostMode. They also refuse direct
// calls, so enabling a route accidentally can never create a Windows proxy.
func httpProxyHandlerV1(_ *Agent) func(*echo.Context) error {
	return func(c *echo.Context) error {
		return c.String(http.StatusForbidden, "network proxy disabled on Windows")
	}
}

func httpProxyHandlerV2(_ *Agent) tunnel.HandlerFunc {
	return func(ctx tunnel.Context, stream io.ReadWriteCloser) error {
		defer stream.Close()
		return ctx.Error(errors.New("network proxy disabled on Windows"))
	}
}
