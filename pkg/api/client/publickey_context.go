package client

import (
	"context"
	"errors"

	"github.com/shellhub-io/shellhub/pkg/models"
)

// AuthPublicKeyWithContext requires a context-aware authorizer. It never falls
// back to an unbounded call when an adapter does not implement this capability.
// The existing Client interface and its Unix callers remain compatible.
func AuthPublicKeyWithContext(ctx context.Context, api Client, req *models.PublicKeyAuthRequest, token string) (*models.PublicKeyAuthResponse, error) {
	bounded, ok := api.(interface {
		AuthPublicKeyContext(context.Context, *models.PublicKeyAuthRequest, string) (*models.PublicKeyAuthResponse, error)
	})
	if !ok {
		return nil, errors.New("API client lacks bounded SSH authorization")
	}
	return bounded.AuthPublicKeyContext(ctx, req, token)
}

func (c *client) AuthPublicKeyContext(ctx context.Context, req *models.PublicKeyAuthRequest, token string) (*models.PublicKeyAuthResponse, error) {
	var result *models.PublicKeyAuthResponse
	response, err := c.http.R().SetContext(ctx).SetBody(req).SetResult(&result).SetAuthToken(token).Post("/api/auth/ssh")
	return responseResultUntil(ctx, result, response, err)
}
