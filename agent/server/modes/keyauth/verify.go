// Package keyauth verifies ShellHub's signed SSH authorization without host account checks.
package keyauth

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	gliderssh "github.com/gliderlabs/ssh"
	"github.com/shellhub-io/shellhub/pkg/models"
	gossh "golang.org/x/crypto/ssh"
)

// Authorize requests a signed SSH authorization statement from ShellHub.
type Authorize func(context.Context, *models.PublicKeyAuthRequest, string) (*models.PublicKeyAuthResponse, error)

// Verify makes a fresh API request for every authentication. MD5 identifies the
// key on the existing wire protocol; RSA/SHA256 verifies the signed statement.
// There is deliberately no authorization cache shared between connections.
func Verify(ctx context.Context, authorize Authorize, username, device, token string, key gliderssh.PublicKey) error {
	if authorize == nil || key == nil || username == "" || device == "" || token == "" {
		return errors.New("missing SSH authorization input")
	}
	statement, err := json.Marshal(struct {
		Username  string `json:"Username"`
		Namespace string `json:"Namespace"`
	}{username, device})
	if err != nil {
		return err
	}
	response, err := authorize(ctx, &models.PublicKeyAuthRequest{
		Fingerprint: gossh.FingerprintLegacyMD5(key), Data: string(statement),
	}, token)
	if err != nil {
		return fmt.Errorf("SSH authorization refused: %w", err)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if response == nil {
		return errors.New("empty SSH authorization response")
	}
	signature, err := base64.StdEncoding.DecodeString(response.Signature)
	if err != nil {
		return fmt.Errorf("invalid SSH authorization encoding: %w", err)
	}
	cryptoKey, ok := key.(gossh.CryptoPublicKey)
	if !ok {
		return errors.New("SSH key does not expose a crypto public key")
	}
	publicKey, ok := cryptoKey.CryptoPublicKey().(*rsa.PublicKey)
	if !ok {
		return errors.New("ShellHub authorization requires an RSA signer")
	}
	hash := sha256.Sum256(statement)
	if err := rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, hash[:], signature); err != nil {
		return fmt.Errorf("invalid SSH authorization signature: %w", err)
	}
	return nil
}
