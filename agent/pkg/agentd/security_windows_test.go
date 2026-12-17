package agentd

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shellhub-io/shellhub/agent/pkg/keygen"
	"github.com/shellhub-io/shellhub/agent/server"
	"github.com/shellhub-io/shellhub/pkg/api/client"
	"github.com/shellhub-io/shellhub/pkg/models"
	gossh "golang.org/x/crypto/ssh"
)

type securityFixture struct {
	mode         *WindowsHostMode
	api          *httptest.Server
	signer       gossh.Signer
	hostKey      gossh.PublicKey
	address      string
	active       atomic.Bool
	badSignature atomic.Bool
	calls        atomic.Int32
}

func newSecurityFixture(t *testing.T) *securityFixture {
	t.Helper()
	f := new(securityFixture)
	f.active.Store(true)
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f.signer, err = gossh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	f.api = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		var req models.PublicKeyAuthRequest
		if r.URL.Path != "/api/auth/ssh" || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer device-token" || json.NewDecoder(r.Body).Decode(&req) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !f.active.Load() || req.Fingerprint != gossh.FingerprintLegacyMD5(f.signer.PublicKey()) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var statement struct{ Username, Namespace string }
		if json.Unmarshal([]byte(req.Data), &statement) != nil || statement.Username != "shellhub-admin" || statement.Namespace != "test-device" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		digest := sha256.Sum256([]byte(req.Data))
		if f.badSignature.Load() {
			digest[0] ^= 1
		}
		signature, err := rsa.SignPKCS1v15(rand.Reader, private, crypto.SHA256, digest[:])
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(models.PublicKeyAuthResponse{Signature: base64.StdEncoding.EncodeToString(signature)})
	}))
	t.Cleanup(f.api.Close)
	api, err := client.NewClient(f.api.URL)
	if err != nil {
		t.Fatal(err)
	}
	f.mode, err = NewWindowsHostMode("shellhub-admin")
	if err != nil {
		t.Fatal(err)
	}
	f.mode.authTimeout = 300 * time.Millisecond
	f.mode.credentials = func() (string, string) { return "test-device", "device-token" }
	f.mode.authorize = func(ctx context.Context, req *models.PublicKeyAuthRequest, token string) (*models.PublicKeyAuthResponse, error) {
		return client.AuthPublicKeyWithContext(ctx, api, req, token)
	}
	keyPath := filepath.Join(t.TempDir(), "host.key")
	if err := keygen.GeneratePrivateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	hostPrivate, err := keygen.ReadPrivateKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := gossh.NewSignerFromKey(hostPrivate)
	if err != nil {
		t.Fatal(err)
	}
	f.hostKey = hostSigner.PublicKey()
	sshd := server.NewServer(f.mode, windowsSSHServerConfig(&Config{PrivateKey: keyPath, KeepAliveInterval: 1}))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.address = listener.Addr().String()
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go sshd.HandleConn(conn)
		}
	}()
	return f
}

func (f *securityFixture) dial(user string, auth gossh.AuthMethod) (*gossh.Client, error) {
	return gossh.Dial("tcp", f.address, &gossh.ClientConfig{User: user, Auth: []gossh.AuthMethod{auth}, HostKeyCallback: gossh.FixedHostKey(f.hostKey), Timeout: 3 * time.Second})
}

func (f *securityFixture) connect(t *testing.T) *gossh.Client {
	t.Helper()
	conn, err := f.dial("shellhub-admin", gossh.PublicKeys(f.signer))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestWindowsSecurityOnlyDedicatedLogin(t *testing.T) {
	f := newSecurityFixture(t)
	_ = f.connect(t)
	for _, user := range []string{"Administrator", "SHELLHUB-ADMIN", `.\shellhub-admin`, `host\shellhub-admin`, "shellhub-admin@domain", ""} {
		before := f.calls.Load()
		conn, err := f.dial(user, gossh.PublicKeys(f.signer))
		if err == nil {
			_ = conn.Close()
			t.Fatalf("accepted unauthorized login %q", user)
		}
		if f.calls.Load() != before {
			t.Fatalf("unexpected API request for disallowed login %q", user)
		}
	}
	before := f.calls.Load()
	if conn, err := f.dial("shellhub-admin", gossh.Password("not-used")); err == nil {
		_ = conn.Close()
		t.Fatal("password accepted")
	}
	if f.calls.Load() != before {
		t.Fatal("password authentication reached key API")
	}
}

func TestWindowsSecurityRevocationPreservesEstablishedSession(t *testing.T) {
	f := newSecurityFixture(t)
	conn := f.connect(t)
	session, err := conn.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	f.active.Store(false)
	if denied, err := f.dial("shellhub-admin", gossh.PublicKeys(f.signer)); err == nil {
		_ = denied.Close()
		t.Fatal("revoked key accepted on new connection")
	}
	if err := session.Setenv("SESSION_LIVENESS", "after-revocation"); err != nil {
		t.Fatalf("established session closed by revocation: %v", err)
	}
}

func TestWindowsSecurityPasswordAndPublicKey(t *testing.T) {
	f := newSecurityFixture(t)
	var calls atomic.Int32
	f.mode.password = func(password string) bool { calls.Add(1); return password == "local-Windows-test-secret" }
	conn, err := f.dial("shellhub-admin", gossh.Password("local-Windows-test-secret"))
	if err != nil {
		t.Fatal("password method not offered or rejected:", err)
	}
	conn.Close()
	_ = f.connect(t) // the same SSH server still offers publickey
	for _, tc := range []struct{ user, password string }{
		{"shellhub-admin", "wrong"}, {"other", "local-Windows-test-secret"}, {`\.\shellhub-admin`, "local-Windows-test-secret"},
		{`DOMAIN\shellhub-admin`, "local-Windows-test-secret"}, {"agent@example.test", "local-Windows-test-secret"},
		{"SHELLHUB-ADMIN", "local-Windows-test-secret"}, {"shellhub-admin", ""}, {"shellhub-admin", "bad\x00secret"},
	} {
		before := calls.Load()
		if denied, err := f.dial(tc.user, gossh.Password(tc.password)); err == nil {
			denied.Close()
			t.Fatal("unauthorized password login accepted")
		}
		if (tc.user != "shellhub-admin" || tc.password == "" || tc.password == "bad\x00secret") && calls.Load() != before {
			t.Fatal("rejected username/input reached password verifier")
		}
	}
	// Key revocation is independent: password authentication does not consult
	// the public-key API and remains available with a valid local password.
	f.active.Store(false)
	if denied, err := f.dial("shellhub-admin", gossh.PublicKeys(f.signer)); err == nil {
		denied.Close()
		t.Fatal("revoked key accepted")
	}
	before := f.calls.Load()
	conn, err = f.dial("shellhub-admin", gossh.Password("local-Windows-test-secret"))
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if f.calls.Load() != before {
		t.Fatal("password authentication consulted key API")
	}
}

func TestWindowsSecurityRejectsUnknownKeyAndForgedSignature(t *testing.T) {
	f := newSecurityFixture(t)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	otherSigner, err := gossh.NewSignerFromKey(other)
	if err != nil {
		t.Fatal(err)
	}
	if conn, err := f.dial("shellhub-admin", gossh.PublicKeys(otherSigner)); err == nil {
		_ = conn.Close()
		t.Fatal("unknown key accepted")
	}
	f.badSignature.Store(true)
	if conn, err := f.dial("shellhub-admin", gossh.PublicKeys(f.signer)); err == nil {
		_ = conn.Close()
		t.Fatal("forged authorization signature accepted")
	}
}

func TestWindowsSecurityAPIFailureIsBoundedAndPreservesSession(t *testing.T) {
	f := newSecurityFixture(t)
	conn := f.connect(t)
	session, err := conn.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	f.api.Close()
	start := time.Now()
	if denied, err := f.dial("shellhub-admin", gossh.PublicKeys(f.signer)); err == nil {
		_ = denied.Close()
		t.Fatal("offline API accepted a new connection")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("authorization exceeded its bounded deadline")
	}
	if err := session.Setenv("SESSION_LIVENESS", "after-outage"); err != nil {
		t.Fatalf("established session closed during API outage: %v", err)
	}
}

func TestWindowsSecurityRejectsInvalidTLSCertificate(t *testing.T) {
	f := newSecurityFixture(t)
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("untrusted TLS server received an authorization request")
	}))
	defer tlsServer.Close()
	api, err := client.NewClient(tlsServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	f.mode.authorize = func(ctx context.Context, req *models.PublicKeyAuthRequest, token string) (*models.PublicKeyAuthResponse, error) {
		return client.AuthPublicKeyWithContext(ctx, api, req, token)
	}
	if conn, err := f.dial("shellhub-admin", gossh.PublicKeys(f.signer)); err == nil {
		_ = conn.Close()
		t.Fatal("untrusted TLS certificate accepted")
	}
}

func TestWindowsSecurityAllowsTCPForwarding(t *testing.T) {
	f := newSecurityFixture(t)
	client := f.connect(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		data, err := io.ReadAll(conn)
		if err == nil {
			_, _ = conn.Write(data)
		}
	}()
	// Resolve the target name on Windows, not at the SSH client.
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	conn, err := client.Dial("tcp", net.JoinHostPort("localhost", port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("Windows TCP été\x00\xff")); err != nil {
		t.Fatal(err)
	}
	if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(conn)
	if err != nil || string(data) != "Windows TCP été\x00\xff" {
		t.Fatalf("reply after EOF: %q, %v", data, err)
	}
}

func TestWindowsSecurityRejectsUnsupportedForwarding(t *testing.T) {
	f := newSecurityFixture(t)
	conn := f.connect(t)
	session, err := conn.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	for _, request := range []string{"auth-agent-req@openssh.com", "x11-req"} {
		ok, err := session.SendRequest(request, true, nil)
		if err != nil || ok {
			t.Fatalf("request %s: accepted=%v err=%v", request, ok, err)
		}
	}

	for _, request := range []string{"tcpip-forward", "cancel-tcpip-forward", "streamlocal-forward@openssh.com", "cancel-streamlocal-forward@openssh.com"} {
		ok, _, err := conn.SendRequest(request, true, gossh.Marshal(struct {
			Address string
			Port    uint32
		}{"127.0.0.1", 0}))
		if err != nil || ok {
			t.Fatalf("global request %s: accepted=%v err=%v", request, ok, err)
		}
	}
	for _, channelType := range []string{"auth-agent@openssh.com", "direct-streamlocal@openssh.com", "forwarded-tcpip", "tun@openssh.com"} {
		channel, _, err := conn.OpenChannel(channelType, nil)
		if err == nil {
			_ = channel.Close()
			t.Fatalf("channel %s accepted", channelType)
		}
	}
	if err := session.RequestSubsystem("sftp"); err == nil {
		t.Fatal("SFTP enabled before its implementation")
	}
}

func TestWindowsSecurityRequiresExplicitLocalAccount(t *testing.T) {
	for _, user := range []string{"", `domain\user`, "user@domain", "bad\nname", "trailing.", "name/other"} {
		if _, err := NewWindowsHostMode(user); err == nil {
			t.Fatalf("accepted invalid local account %q", user)
		}
	}
}
