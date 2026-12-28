package oidc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"otc-auth/common"
	"otc-auth/common/endpoints"
	"otc-auth/tokenstore"

	"github.com/go-http-utils/headers"
	"github.com/golang/glog"
)

type AuthService struct {
	authUserFn           func(common.AuthInfo, context.Context) (*common.OidcCredentialsResponse, error)
	authServiceAccountFn func(context.Context, common.AuthInfo, common.HTTPClient) (*common.OidcCredentialsResponse, error)
	authTokenExchangeFn  func(context.Context, common.OidcCredentialsResponse,
		common.AuthInfo, common.HTTPClient) (*common.TokenResponse, error)
	authDeviceFn func(context.Context, common.AuthInfo) (*common.OidcCredentialsResponse, error)
	refreshFn    func(context.Context, common.AuthInfo, string) (*common.OidcCredentialsResponse, string, error)
	revokeFn     func(context.Context, common.AuthInfo, string) error
	store        tokenstore.Store
	lockFn       func(func() error) error
}

func newAuthService() *AuthService {
	return &AuthService{
		authUserFn:           authenticateWithIdp,
		authServiceAccountFn: authenticateServiceAccountWithIdp,
		authTokenExchangeFn:  authenticateWithServiceProvider,
		authDeviceFn:         deviceLoginWithIdp,
		refreshFn:            refreshWithIdp,
		revokeFn:             revokeAtIdp,
		store:                tokenstore.New(),
		lockFn:               tokenstore.WithLock,
	}
}

func (s *AuthService) authenticate(ctx context.Context,
	authInfo common.AuthInfo,
) (*common.TokenResponse, error) {
	var oidcCredentials *common.OidcCredentialsResponse
	var err error
	httpClient := common.NewHTTPClient(authInfo.SkipTLS)

	if authInfo.IsServiceAccount {
		oidcCredentials, err = s.authServiceAccountFn(ctx, authInfo, httpClient)
	} else {
		oidcCredentials, err = s.authenticateUser(ctx, authInfo)
	}

	if err != nil {
		return nil, err
	}

	return s.authTokenExchangeFn(ctx, *oidcCredentials, authInfo, httpClient)
}

func (s *AuthService) authenticateUser(ctx context.Context,
	authInfo common.AuthInfo,
) (*common.OidcCredentialsResponse, error) {
	if !authInfo.NoRefresh && !usesProtectedTransport(authInfo.IdpURL) {
		glog.V(common.InfoLogLevel).Info(
			"info: the identity provider isn't reached over HTTPS, neither using nor storing a refresh token")
		authInfo.NoRefresh = true
	}
	creds, err := s.trySilentRefresh(ctx, authInfo)
	if err == nil {
		return creds, nil
	}
	loginHelps := errors.Is(err, errNoSilentLogin)
	if authInfo.NonInteractive {
		if loginHelps {
			return nil, common.ErrLoginRequired
		}
		return nil, fmt.Errorf("silent login failed: %w", err)
	}
	if !loginHelps {
		glog.V(common.InfoLogLevel).Infof("info: silent login failed, a person has to log in: %v", err)
	}

	if authInfo.DeviceCode {
		creds, err = s.authDeviceFn(ctx, authInfo)
	} else {
		creds, err = s.authUserFn(authInfo, ctx)
	}
	if err != nil {
		return nil, err
	}
	if err = s.rememberRefreshToken(authInfo, creds.RefreshToken); err != nil {
		glog.V(common.InfoLogLevel).Infof("info: refresh token not stored, the next login is interactive: %v", err)
	}
	return creds, nil
}

func AuthenticateAndGetUnscopedToken(ctx context.Context,
	authInfo common.AuthInfo,
) (*common.TokenResponse, error) {
	service := newAuthService()
	return service.authenticate(ctx, authInfo)
}

//nolint:gochecknoglobals // lets tests skip the wait
var exchangeRetryWait = time.Second

const exchangeRetries = 3

func authenticateWithServiceProvider(ctx context.Context, oidcCredentials common.OidcCredentialsResponse,
	authInfo common.AuthInfo, client common.HTTPClient,
) (*common.TokenResponse, error) {
	url := endpoints.IdentityProviders(authInfo.IdpName, string(authInfo.AuthProtocol), authInfo.Region)

	if !strings.HasPrefix(oidcCredentials.BearerToken, "Bearer ") {
		oidcCredentials.BearerToken = fmt.Sprintf("Bearer %s", oidcCredentials.BearerToken)
	}

	var tokenResponse *common.TokenResponse
	var err error
	for attempt := 0; ; attempt++ {
		var retry bool
		tokenResponse, retry, err = exchangeToken(ctx, url, oidcCredentials.BearerToken, client)
		// The cloud intermittently rejects a valid ID token and accepts the same one a second later (seen 2026-12-28).
		if !retry || attempt == exchangeRetries {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(attempt+1) * exchangeRetryWait):
		}
	}
	if err != nil {
		return nil, err
	}
	tokenResponse.Token.User.Name = oidcCredentials.Claims.PreferredUsername

	return tokenResponse, nil
}

func exchangeToken(ctx context.Context, url, bearerToken string, client common.HTTPClient,
) (*common.TokenResponse, bool, error) {
	request, err := common.NewRequest(ctx, http.MethodPost, url, nil)
	if err != nil {
		return nil, false, fmt.Errorf("couldn't get new request: %w", err)
	}
	request.Header.Add(headers.Authorization, bearerToken)

	response, err := client.MakeRequest(request)
	if err != nil {
		return nil, false, fmt.Errorf("couldn't make request: %w", err)
	}
	defer response.Body.Close()

	tokenResponse, err := common.GetCloudCredentialsFromResponse(response)
	if err != nil {
		return nil, response.StatusCode == http.StatusBadRequest,
			fmt.Errorf("couldn't get cloud credentials from response: %w", err)
	}
	return tokenResponse, false, nil
}
