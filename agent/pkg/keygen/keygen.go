package keygen

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"

	"github.com/pkg/errors"
)

var (
	// ErrPemDecode is returned when PEM decoding fails.
	ErrPemDecode = errors.New("PEM decode error")

	// ErrPathTraversal is returned when a filename escapes the declared base directory.
	ErrPathTraversal = errors.New("path escapes base directory")

	// ErrKeyPermissions reports unsafe private-file permissions. On Windows,
	// exposed existing objects are rejected instead of being silently adopted.
	ErrKeyPermissions = errors.New("cannot restrict private key permissions")
)

// GeneratePrivateKey writes a new 2048-bit RSA key to filename in PEM form, creating the
// directory if needed. Windows uses native ACLs at creation and refuses existing files;
// Unix preserves its historical overwrite behavior. Use [EnsurePrivateKey] to reuse a key.
func GeneratePrivateKey(filename string) error {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}

	f, err := openPrivateKeyForWrite(filename)
	if err != nil {
		return err
	}

	defer f.Close() //nolint:errcheck

	privateKey := &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	}

	err = pem.Encode(f, privateKey)
	if err != nil {
		return err
	}

	return f.Sync()
}

// EnsurePrivateKey makes sure filename holds a private key readable only by its owner. A missing
// key is generated; an existing one keeps its content and loses any group or other permission. It
// reports [ErrKeyPermissions] when protection cannot be guaranteed. Windows
// validates native ACLs and fails closed; only Unix retains the legacy warning policy.
func EnsurePrivateKey(filename string) error {
	return ensurePrivateKey(filename)
}

// ReadPrivateKey loads a PEM-encoded PKCS#1 RSA private key from filename. It returns the error
// reading the file, [ErrPemDecode] when the file holds no PEM block, and the parse error when the
// block is not a PKCS#1 RSA key.
func ReadPrivateKey(filename string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(filename) //nolint:gosec // filename is a configured key path, not user-supplied taint input.
	if err != nil {
		return nil, err
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, ErrPemDecode
	}

	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

// EncodePublicKeyToPem renders key in the PEM form the server expects at enrolment.
func EncodePublicKeyToPem(key *rsa.PublicKey) []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: x509.MarshalPKCS1PublicKey(key),
	})
}
