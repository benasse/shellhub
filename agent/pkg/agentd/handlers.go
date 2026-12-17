package agentd

import (
	"github.com/labstack/echo/v5"
	"github.com/pkg/errors"
	"github.com/shellhub-io/shellhub/agent/pkg/tunnel"
	"github.com/shellhub-io/shellhub/pkg/tunnelproto"
	log "github.com/sirupsen/logrus"
	"io"
	"net"
	"net/http"
	"syscall"
)

// Reasons the HTTP proxy sends the server when it cannot reach its target. They are fixed so the
// raw dial error, which can carry an internal address, never leaves the device.
var (
	ErrProxyConnectionRefused  = errors.New("connection refused")
	ErrProxyConnectionTimedOut = errors.New("connection timed out")
	ErrProxyHostUnreachable    = errors.New("host unreachable")
	ErrProxyHostNotFound       = errors.New("host not found")
	ErrProxyDial               = errors.New("failed to dial to the address and port")
)

func dialFailure(err error) error {
	var dnsErr *net.DNSError

	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return ErrProxyConnectionRefused
	case errors.Is(err, syscall.ETIMEDOUT):
		return ErrProxyConnectionTimedOut
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return ErrProxyHostUnreachable
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		return ErrProxyHostNotFound
	default:
		return ErrProxyDial
	}
}

func sshHandlerV2(agent *Agent) tunnel.HandlerFunc {
	return func(ctx tunnel.Context, rwc io.ReadWriteCloser) error {
		defer rwc.Close() //nolint:errcheck

		header, err := ctx.Header()
		if err != nil {
			log.WithError(err).Error("failed to get the headers from the connection")

			return err
		}

		id := header.ID

		conn, ok := rwc.(net.Conn)
		if !ok {
			log.Error("failed to cast the ReadWriteCloser to net.Conn")

			return errors.New("failed to cast the ReadWriteCloser to net.Conn")
		}

		agent.server.Sessions.Store(id, conn)
		agent.server.HandleConn(conn)
		agent.server.Sessions.CompareAndDelete(id, conn)

		return nil
	}
}

func sshCloseHandlerV2(agent *Agent) tunnel.HandlerFunc {
	return func(ctx tunnel.Context, rwc io.ReadWriteCloser) error {
		defer rwc.Close() //nolint:errcheck

		header, err := ctx.Header()
		if err != nil {
			log.WithError(err).Error("failed to get the headers from the connection")

			return err
		}

		id := header.ID

		agent.server.CloseSession(id)

		log.WithFields(
			log.Fields{
				"id":             id,
				"version":        agent.config.Version,
				"tenant_id":      agent.authData.Namespace,
				"server_address": agent.config.ServerAddress,
			},
		).Info("A tunnel connection was closed")

		return nil
	}
}

// The V1 tunnel routes, in the "METHOD://path" form [tunnel.TunnelV1.Handle] parses.
const (
	HandleSSHOpenV1   = "GET://" + tunnelproto.SSHOpenPathV1 + ":id"
	HandleSSHCloseV1  = "GET://" + tunnelproto.SSHClosePathV1 + ":id"
	HandleHTTPProxyV1 = "CONNECT://" + tunnelproto.HTTPProxyPathV1 + ":addr"
)

func sshHandlerV1(ag *Agent) func(c *echo.Context) error {
	return func(c *echo.Context) error {
		hj, ok := c.Response().(http.Hijacker)
		if !ok {
			return c.String(http.StatusInternalServerError, "webserver doesn't support hijacking")
		}

		conn, _, err := hj.Hijack()
		if err != nil {
			return c.String(http.StatusInternalServerError, "failed to hijack connection")
		}

		id := c.Param("id")
		httpConn, ok := c.Request().Context().Value("http-conn").(net.Conn)
		if !ok {
			return c.String(http.StatusInternalServerError, "hijacked connection missing from the request context")
		}

		ag.server.Sessions.Store(id, httpConn)
		ag.server.HandleConn(httpConn)
		ag.server.Sessions.CompareAndDelete(id, httpConn)

		_ = conn.Close()

		return nil
	}
}

func sshCloseHandlerV1(a *Agent) func(c *echo.Context) error {
	return func(c *echo.Context) error {
		id := c.Param("id")
		a.server.CloseSession(id)

		log.WithFields(
			log.Fields{
				"id":             id,
				"version":        a.config.Version,
				"tenant_id":      a.authData.Namespace,
				"server_address": a.config.ServerAddress,
			},
		).Info("A tunnel connection was closed")

		return nil
	}
}
