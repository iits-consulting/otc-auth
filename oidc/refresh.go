package oidc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"otc-auth/common"
	"otc-auth/tokenstore"

	"github.com/golang/glog"
)

// The token store lock is held during two keychain calls and one call to the identity provider,
// which together must give up before a waiting process does.
const idpCallTimeout = tokenstore.LockTimeout - 2*tokenstore.KeychainTimeout - 3*time.Second

var (
	errNoSilentLogin = errors.New("no usable refresh token")

	ErrRefreshTokenKept = errors.New("the refresh token may still be in the keychain")
)

func refreshWithIdp(ctx context.Context, params common.AuthInfo,
	refreshToken string,
) (*common.OidcCredentialsResponse, string, error) {
	return newIdpClient().refresh(ctx, params, refreshToken)
}

func deviceLoginWithIdp(ctx context.Context, params common.AuthInfo) (*common.OidcCredentialsResponse, error) {
	return newIdpClient().deviceLogin(ctx, params, os.Stderr)
}

func revokeAtIdp(ctx context.Context, params common.AuthInfo, refreshToken string) error {
	return newIdpClient().revoke(ctx, params, refreshToken)
}

// trySilentRefresh logs in with the stored refresh token. It returns errNoSilentLogin when only an
// interactive login can help, and any other error when the attempt failed for another reason.
func (s *AuthService) trySilentRefresh(ctx context.Context,
	authInfo common.AuthInfo,
) (*common.OidcCredentialsResponse, error) {
	if authInfo.NoRefresh {
		return nil, errNoSilentLogin
	}
	var creds *common.OidcCredentialsResponse

	err := s.lockFn(func() error {
		stored, err := s.store.Get(authInfo.DomainName)
		if errors.Is(err, tokenstore.ErrNotFound) {
			return errNoSilentLogin
		}
		if err != nil {
			return err
		}
		if !stored.IssuedFor(authInfo.IdpURL, authInfo.ClientID, authInfo.OidcScopes) {
			glog.V(common.InfoLogLevel).Info(
				"info: stored refresh token is for another identity provider, client or set of scopes, not using it")
			return errNoSilentLogin
		}

		refreshCtx, cancel := context.WithTimeout(ctx, idpCallTimeout)
		defer cancel()
		var rotated string
		creds, rotated, err = s.refreshFn(refreshCtx, authInfo, stored.RefreshToken)
		if refreshTokenRejected(err) {
			glog.V(common.InfoLogLevel).Infof("info: stored refresh token is no longer accepted: %v", err)
			_ = s.store.Delete(authInfo.DomainName)
			return errNoSilentLogin
		}
		// An identity provider that rotates refresh tokens has used up the old one by now,
		// whatever happens to the rest of the login.
		if rotated != stored.RefreshToken {
			if storeErr := s.rememberRefreshToken(authInfo, rotated); storeErr != nil {
				fmt.Fprintf(os.Stderr, "warning: new refresh token not stored, the next login may need a person: %v\n",
					storeErr)
			}
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return creds, nil
}

func (s *AuthService) rememberRefreshToken(authInfo common.AuthInfo, refreshToken string) error {
	if refreshToken == "" || authInfo.NoRefresh {
		return nil
	}
	token := tokenstore.Token{
		IdpURL:       authInfo.IdpURL,
		ClientID:     authInfo.ClientID,
		Scopes:       authInfo.OidcScopes,
		RefreshToken: refreshToken,
	}
	return s.store.Set(authInfo.DomainName, token)
}

func (s *AuthService) forgetRefreshToken(ctx context.Context, domainName, clientSecret string) error {
	stored, err := s.store.Get(domainName)
	switch {
	case errors.Is(err, tokenstore.ErrNotFound):
		return s.deleteRefreshToken(domainName)
	case errors.Is(err, tokenstore.ErrTimeout):
		return fmt.Errorf("%w: %w", ErrRefreshTokenKept, err)
	case err != nil:
		// Machines without a keychain end up here on every call and have nothing stored, so this is no failure.
		return fmt.Errorf("couldn't look for a stored refresh token, the keychain isn't available: %w", err)
	}

	revokeCtx, cancel := context.WithTimeout(ctx, idpCallTimeout)
	defer cancel()
	issuedTo := common.AuthInfo{IdpURL: stored.IdpURL, ClientID: stored.ClientID, ClientSecret: clientSecret}
	revokeErr := s.revokeFn(revokeCtx, issuedTo, stored.RefreshToken)

	if err = s.deleteRefreshToken(domainName); err != nil {
		return err
	}
	if revokeErr != nil {
		return fmt.Errorf("refresh token deleted from the keychain, but not revoked at the identity provider: %w",
			revokeErr)
	}
	return nil
}

func (s *AuthService) deleteRefreshToken(domainName string) error {
	if err := s.store.Delete(domainName); err != nil {
		return fmt.Errorf("%w: %w", ErrRefreshTokenKept, err)
	}
	return nil
}

// ForgetRefreshToken revokes the stored refresh token of a domain at the identity provider that issued it
// and deletes it. The error wraps ErrRefreshTokenKept unless the token is gone from the keychain.
func ForgetRefreshToken(ctx context.Context, domainName, clientSecret string) error {
	service := newAuthService()
	locked := false
	err := service.lockFn(func() error {
		locked = true
		return service.forgetRefreshToken(ctx, domainName, clientSecret)
	})
	if err != nil && !locked {
		return fmt.Errorf("%w: %w", ErrRefreshTokenKept, err)
	}
	return err
}
