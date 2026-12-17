package server_test

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/shellhub-io/shellhub/agent/pkg/keygen"
	"github.com/shellhub-io/shellhub/agent/server"
	"github.com/shellhub-io/shellhub/agent/server/modes/mocks"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"
)

func forwardingClient(t *testing.T, cfg server.Config) *gossh.Client {
	t.Helper()
	cfg.PrivateKey = filepath.Join(t.TempDir(), "host.key")
	require.NoError(t, keygen.GeneratePrivateKey(cfg.PrivateKey))
	auth := mocks.NewMockAuthenticator(t)
	auth.EXPECT().Password(mock.Anything, "test", "secret").Return(true)
	sessions := mocks.NewMockSessioner(t)
	sessions.EXPECT().Exec(mock.Anything).Return(nil).Maybe()
	sshd := server.NewServer(mode{auth, sessions}, &cfg)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			sshd.HandleConn(conn)
		}
	}()
	client, err := gossh.Dial("tcp", listener.Addr().String(), &gossh.ClientConfig{
		User: "test", Auth: []gossh.AuthMethod{gossh.Password("secret")},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(), //nolint:gosec // ephemeral test-only host
		Timeout:         5 * time.Second,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	// Bound stalled channel operations as well as the initial TCP dial.
	timer := time.AfterFunc(15*time.Second, func() { _ = client.Close() })
	t.Cleanup(func() { timer.Stop() })
	return client
}

func TestRestrictedSessionsAllowTCPForwardingAndHalfClose(t *testing.T) {
	client := forwardingClient(t, server.Config{RestrictSessions: true, Features: server.LocalPortForwardFeature})
	target, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = target.Close() })
	go func() {
		for {
			conn, err := target.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				data, err := io.ReadAll(conn)
				if err == nil {
					// The complete reply only exists after the client's EOF.
					_, _ = conn.Write(append([]byte("reply:"), data...))
				}
			}()
		}
	}()
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := range 4 {
		wg.Go(func() {
			conn, err := client.Dial("tcp", target.Addr().String())
			if err != nil {
				errs <- err
				return
			}
			defer conn.Close()
			payload := bytes.Repeat([]byte{byte(i), 0, 255, 17}, 64*1024)
			if _, err = conn.Write(payload); err == nil {
				err = conn.(interface{ CloseWrite() error }).CloseWrite()
			}
			if err == nil {
				var reply []byte
				reply, err = io.ReadAll(conn)
				if err == nil && !bytes.Equal(reply, append([]byte("reply:"), payload...)) {
					err = fmt.Errorf("channel %d lost or mixed its reply", i)
				}
			}
			errs <- err
		})
	}
	// Session channels still work while the TCP channels coexist.
	runExecChannels(t, client, 2)
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := closed.Addr().String()
	require.NoError(t, closed.Close())
	_, err = client.Dial("tcp", address)
	require.Error(t, err, "an unreachable destination must fail without closing SSH")
	runExecChannels(t, client, 1)
}

func TestForwardingDisabledOverridesFeatures(t *testing.T) {
	for _, cfg := range []server.Config{
		{RestrictSessions: true},
		{RestrictSessions: true, DisableForwarding: true, Features: server.LocalPortForwardFeature},
	} {
		client := forwardingClient(t, cfg)
		_, err := client.Dial("tcp", "127.0.0.1:1")
		var rejection *gossh.OpenChannelError
		require.ErrorAs(t, err, &rejection)
		if cfg.DisableForwarding {
			require.Equal(t, gossh.UnknownChannelType, rejection.Reason)
		} else {
			require.Equal(t, gossh.Prohibited, rejection.Reason)
		}
	}
}

func TestForwardingDisconnectClosesTarget(t *testing.T) {
	client := forwardingClient(t, server.Config{RestrictSessions: true, Features: server.LocalPortForwardFeature})
	target, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer target.Close()
	peerClosed := make(chan error, 1)
	go func() {
		conn, err := target.Accept()
		if err != nil {
			peerClosed <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, err = io.Copy(io.Discard, conn)
		peerClosed <- err
	}()
	forward, err := client.Dial("tcp", target.Addr().String())
	require.NoError(t, err)
	defer forward.Close()
	require.NoError(t, client.Close())
	select {
	case err := <-peerClosed:
		require.NoError(t, err)
	case <-time.After(6 * time.Second):
		t.Fatal("target socket survived SSH disconnect")
	}
}
