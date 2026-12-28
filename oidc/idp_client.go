package oidc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"otc-auth/common"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-http-utils/headers"
	"github.com/golang/glog"
	"golang.org/x/oauth2"
)

const (
	errorCodeInvalidGrant = "invalid_grant"
	tokenTypeRefreshToken = "refresh_token"

	idpRequestTimeout = 30 * time.Second
)

type idpClient struct {
	newProvider func(ctx context.Context, issuer string) (*oidc.Provider, error)
	newVerifier func(provider *oidc.Provider, clientID string) iVerifier
	httpClient  *http.Client
}

type idpSession struct {
	provider *oidc.Provider
	config   oauth2.Config
	verifier iVerifier
}

func newIdpClient() *idpClient {
	return &idpClient{
		newProvider: oidc.NewProvider,
		newVerifier: func(provider *oidc.Provider, clientID string) iVerifier {
			return &oidcVerifierWrapper{realVerifier: provider.Verifier(&oidc.Config{ClientID: clientID})}
		},
		httpClient: &http.Client{Timeout: idpRequestTimeout, CheckRedirect: refuseCredentialRedirect},
	}
}

// A 307 or 308 redirect repeats the request body, which holds the refresh token or the client secret,
// at whatever address the answer names.
func refuseCredentialRedirect(request *http.Request, _ []*http.Request) error {
	if request.Method != http.MethodGet {
		return errors.New("the identity provider redirected a request that carries credentials")
	}
	return nil
}

// A proxy's error page can echo the request, credentials included, and the error ends up in logs.
func withoutResponseBody(err error) error {
	var retrieveErr *oauth2.RetrieveError
	if errors.As(err, &retrieveErr) {
		retrieveErr.Body = nil
	}
	return err
}

func usesProtectedTransport(idpURL string) bool {
	parsed, err := url.Parse(idpURL)
	if err != nil {
		return false
	}
	host := parsed.Hostname()
	return parsed.Scheme == "https" || host == "localhost" || net.ParseIP(host).IsLoopback()
}

func (c *idpClient) connect(ctx context.Context, params common.AuthInfo) (context.Context, *idpSession, error) {
	ctx = oidc.ClientContext(ctx, c.httpClient)
	provider, err := c.newProvider(ctx, params.IdpURL)
	if err != nil {
		return ctx, nil, fmt.Errorf("couldn't reach the identity provider: %w", err)
	}
	return ctx, &idpSession{
		provider: provider,
		config: oauth2.Config{
			ClientID:     params.ClientID,
			ClientSecret: params.ClientSecret,
			Endpoint:     provider.Endpoint(),
			Scopes:       params.OidcScopes,
		},
		verifier: c.newVerifier(provider, params.ClientID),
	}, nil
}

func (s *idpSession) credentials(ctx context.Context, token *oauth2.Token) (*common.OidcCredentialsResponse, error) {
	rawIDToken, ok := token.Extra(idTokenField).(string)
	if !ok || rawIDToken == "" {
		return nil, errors.New("no id_token field in oauth2 token")
	}
	if len(rawIDToken) > maxIDTokenLength {
		glog.Warningf(
			"warning: id token longer than %d characters – consider removing some groups or roles",
			maxIDTokenLength,
		)
	}
	idToken, err := s.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("couldn't verify id token: %w", err)
	}

	var creds common.OidcCredentialsResponse
	if err = idToken.Claims(&creds.Claims); err != nil {
		return nil, err
	}
	creds.BearerToken = fmt.Sprintf("Bearer %s", rawIDToken)
	creds.RefreshToken = token.RefreshToken
	return &creds, nil
}

// refresh also returns the refresh token to use from now on, even when the new ID token turns out unusable.
func (c *idpClient) refresh(ctx context.Context, params common.AuthInfo,
	refreshToken string,
) (*common.OidcCredentialsResponse, string, error) {
	ctx, session, err := c.connect(ctx, params)
	if err != nil {
		return nil, "", err
	}
	token, err := session.config.TokenSource(ctx, &oauth2.Token{RefreshToken: refreshToken}).Token()
	if err != nil {
		return nil, "", fmt.Errorf("couldn't refresh token: %w", withoutResponseBody(err))
	}
	creds, err := session.credentials(ctx, token)
	return creds, token.RefreshToken, err
}

// deviceLogin runs the OAuth 2.0 device authorization grant (RFC 8628): the user finishes the login in a
// browser on any device, this machine only polls the identity provider.
func (c *idpClient) deviceLogin(ctx context.Context, params common.AuthInfo,
	out io.Writer,
) (*common.OidcCredentialsResponse, error) {
	ctx, session, err := c.connect(ctx, params)
	if err != nil {
		return nil, err
	}
	if session.config.Endpoint.DeviceAuthURL == "" {
		return nil, errors.New("the identity provider doesn't offer the OAuth 2.0 device authorization grant")
	}
	// Without a fixed style x/oauth2 repeats every pending poll in the other style, and the identity
	// provider answers the doubled polling with slow_down.
	session.config.Endpoint.AuthStyle = oauth2.AuthStyleInParams
	var clientAuth []oauth2.AuthCodeOption
	if params.ClientSecret != "" {
		clientAuth = append(clientAuth, oauth2.SetAuthURLParam("client_secret", params.ClientSecret))
	}
	deviceAuth, err := session.config.DeviceAuth(ctx, clientAuth...)
	if err != nil {
		return nil, fmt.Errorf(
			"couldn't start the device login, client %q may not be allowed to use the device authorization grant: %w",
			params.ClientID, withoutResponseBody(err))
	}
	printDeviceLoginInstructions(out, deviceAuth)

	token, err := session.config.DeviceAccessToken(ctx, deviceAuth)
	if err != nil {
		return nil, fmt.Errorf("device login wasn't completed: %w", withoutResponseBody(err))
	}
	return session.credentials(ctx, token)
}

func printDeviceLoginInstructions(out io.Writer, deviceAuth *oauth2.DeviceAuthResponse) {
	link := deviceAuth.VerificationURIComplete
	if link == "" {
		link = deviceAuth.VerificationURI
	}
	message := fmt.Sprintf("To log in, open this link on any device and confirm the code:\n\n  %s\n\n  Code: %s\n\n",
		link, deviceAuth.UserCode)
	if !deviceAuth.Expiry.IsZero() {
		message += fmt.Sprintf("Waiting for you to finish, the link is valid until %s ...\n",
			deviceAuth.Expiry.Local().Format(time.TimeOnly))
	}
	_, _ = io.WriteString(out, message)
}

func (c *idpClient) revoke(ctx context.Context, params common.AuthInfo, refreshToken string) error {
	ctx, session, err := c.connect(ctx, params)
	if err != nil {
		return err
	}
	var metadata struct {
		RevocationEndpoint string `json:"revocation_endpoint"`
	}
	if err = session.provider.Claims(&metadata); err != nil {
		return fmt.Errorf("couldn't read the identity provider's metadata: %w", err)
	}
	if metadata.RevocationEndpoint == "" {
		return errors.New("the identity provider doesn't offer token revocation")
	}

	form := url.Values{
		"token":           {refreshToken},
		"token_type_hint": {tokenTypeRefreshToken},
		"client_id":       {params.ClientID},
	}
	if params.ClientSecret != "" {
		form.Set("client_secret", params.ClientSecret)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, metadata.RevocationEndpoint,
		strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	request.Header.Set(headers.ContentType, "application/x-www-form-urlencoded")

	response, err := c.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("couldn't reach the revocation endpoint: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("the identity provider answered %s", response.Status)
	}
	return nil
}

// refreshTokenRejected reports whether the identity provider refused the refresh token itself.
// Any other failure (network, outage, client configuration) says nothing about the token.
func refreshTokenRejected(err error) bool {
	var retrieveErr *oauth2.RetrieveError
	return errors.As(err, &retrieveErr) && retrieveErr.ErrorCode == errorCodeInvalidGrant
}
