//nolint:testpackage //whitebox testing
package oidc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"otc-auth/common"
	"otc-auth/tokenstore"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type memoryStore struct {
	tokens                    map[string]tokenstore.Token
	getErr, setErr, deleteErr error
}

func newMemoryStore(stored *tokenstore.Token) *memoryStore {
	store := &memoryStore{tokens: map[string]tokenstore.Token{}}
	if stored != nil {
		store.tokens[testDomain] = *stored
	}
	return store
}

func (m *memoryStore) Get(domainName string) (tokenstore.Token, error) {
	if m.getErr != nil {
		return tokenstore.Token{}, m.getErr
	}
	token, ok := m.tokens[domainName]
	if !ok {
		return tokenstore.Token{}, tokenstore.ErrNotFound
	}
	return token, nil
}

func (m *memoryStore) Set(domainName string, token tokenstore.Token) error {
	if m.setErr != nil {
		return m.setErr
	}
	m.tokens[domainName] = token
	return nil
}

func (m *memoryStore) Delete(domainName string) error {
	if m.deleteErr != nil {
		return m.deleteErr
	}
	delete(m.tokens, domainName)
	return nil
}

const (
	testDomain   = "test-domain"
	testIdpURL   = "https://idp.example/realms/test"
	testClientID = "client"
)

func testScopes() []string {
	return []string{"openid", "offline_access"}
}

func storedToken(refreshToken string) *tokenstore.Token {
	return &tokenstore.Token{
		IdpURL: testIdpURL, ClientID: testClientID, Scopes: testScopes(), RefreshToken: refreshToken,
	}
}

type loginCalls struct {
	refresh, browser, device int
}

type idpBehaviour struct {
	refreshErr error // the token endpoint doesn't hand out tokens
	verifyErr  error // it does, but the new ID token is unusable
	lockErr    error
}

func newTestService(store tokenstore.Store, idp idpBehaviour, calls *loginCalls) *AuthService {
	return &AuthService{
		store: store,
		lockFn: func(fn func() error) error {
			if idp.lockErr != nil {
				return idp.lockErr
			}
			return fn()
		},
		refreshFn: func(context.Context, common.AuthInfo, string) (*common.OidcCredentialsResponse, string, error) {
			calls.refresh++
			if idp.refreshErr != nil {
				return nil, "", idp.refreshErr
			}
			if idp.verifyErr != nil {
				return nil, "rotated", idp.verifyErr
			}
			return &common.OidcCredentialsResponse{BearerToken: "Bearer refreshed"}, "rotated", nil
		},
		authUserFn: func(common.AuthInfo, context.Context) (*common.OidcCredentialsResponse, error) {
			calls.browser++
			return &common.OidcCredentialsResponse{BearerToken: "Bearer browser", RefreshToken: "from-browser"}, nil
		},
		authDeviceFn: func(context.Context, common.AuthInfo) (*common.OidcCredentialsResponse, error) {
			calls.device++
			return &common.OidcCredentialsResponse{BearerToken: "Bearer device", RefreshToken: "from-device"}, nil
		},
	}
}

func TestAuthenticateUser(t *testing.T) {
	rejected := &oauth2.RetrieveError{
		Response:  &http.Response{StatusCode: http.StatusBadRequest},
		ErrorCode: errorCodeInvalidGrant,
	}
	outage := errors.New("dial tcp: timeout")
	noKeychain := errors.New("keychain is locked")
	busy := errors.New("token store is locked by another process")
	badIDToken := errors.New("couldn't verify id token")
	login := common.AuthInfo{
		DomainName: testDomain, IdpURL: testIdpURL, ClientID: testClientID, OidcScopes: testScopes(),
	}
	with := func(change func(*common.AuthInfo)) common.AuthInfo {
		changed := login
		change(&changed)
		return changed
	}
	nonInteractive := with(func(a *common.AuthInfo) { a.NonInteractive = true })

	tests := []struct {
		name           string
		stored         *tokenstore.Token
		getErr, setErr error
		idp            idpBehaviour
		authInfo       common.AuthInfo
		wantBearer     string
		wantErr        error
		wantCalls      loginCalls
		wantStored     string
	}{
		{
			name:   "stored refresh token logs in without a person and is rotated",
			stored: storedToken("old"), authInfo: login,
			wantBearer: "Bearer refreshed", wantCalls: loginCalls{refresh: 1}, wantStored: "rotated",
		},
		{
			name:   "rejected refresh token falls back to the browser",
			stored: storedToken("old"), idp: idpBehaviour{refreshErr: rejected}, authInfo: login,
			wantBearer: "Bearer browser", wantCalls: loginCalls{refresh: 1, browser: 1}, wantStored: "from-browser",
		},
		{
			name:   "outage falls back to the browser",
			stored: storedToken("old"), idp: idpBehaviour{refreshErr: outage}, authInfo: login,
			wantBearer: "Bearer browser", wantCalls: loginCalls{refresh: 1, browser: 1}, wantStored: "from-browser",
		},
		{
			name: "refresh token of another identity provider is never sent",
			stored: &tokenstore.Token{
				IdpURL: "https://other.example", ClientID: testClientID, Scopes: testScopes(), RefreshToken: "old",
			},
			authInfo:   login,
			wantBearer: "Bearer browser", wantCalls: loginCalls{browser: 1}, wantStored: "from-browser",
		},
		{
			name: "refresh token of another client is never sent",
			stored: &tokenstore.Token{
				IdpURL: testIdpURL, ClientID: "other", Scopes: testScopes(), RefreshToken: "old",
			},
			authInfo: nonInteractive,
			wantErr:  common.ErrLoginRequired, wantStored: "old",
		},
		{
			name: "other scopes than the stored token has need a new login",
			stored: &tokenstore.Token{
				IdpURL: testIdpURL, ClientID: testClientID, Scopes: []string{"openid"}, RefreshToken: "old",
			},
			authInfo:   login,
			wantBearer: "Bearer browser", wantCalls: loginCalls{browser: 1}, wantStored: "from-browser",
		},
		{
			name:       "device code replaces the browser",
			authInfo:   with(func(a *common.AuthInfo) { a.DeviceCode = true }),
			wantBearer: "Bearer device", wantCalls: loginCalls{device: 1}, wantStored: "from-device",
		},
		{
			name:     "unreadable keychain falls back to the browser",
			getErr:   noKeychain,
			authInfo: login, wantBearer: "Bearer browser", wantCalls: loginCalls{browser: 1}, wantStored: "from-browser",
		},
		{
			name:     "a refresh token that can't be stored doesn't fail the login",
			setErr:   noKeychain,
			authInfo: login, wantBearer: "Bearer browser", wantCalls: loginCalls{browser: 1},
		},
		{
			name:   "non-interactive: an outage is an ordinary error and keeps the refresh token",
			stored: storedToken("old"), idp: idpBehaviour{refreshErr: outage}, authInfo: nonInteractive,
			wantErr: outage, wantCalls: loginCalls{refresh: 1}, wantStored: "old",
		},
		{
			name:   "non-interactive: a rotated refresh token is kept even if the ID token is unusable",
			stored: storedToken("old"), idp: idpBehaviour{verifyErr: badIDToken}, authInfo: nonInteractive,
			wantErr: badIDToken, wantCalls: loginCalls{refresh: 1}, wantStored: "rotated",
		},
		{
			name:     "non-interactive: an unreadable keychain is an ordinary error, a login wouldn't help",
			getErr:   noKeychain,
			authInfo: nonInteractive, wantErr: noKeychain,
		},
		{
			name:   "non-interactive: a busy token store is an ordinary error and keeps the refresh token",
			stored: storedToken("old"), idp: idpBehaviour{lockErr: busy}, authInfo: nonInteractive,
			wantErr: busy, wantStored: "old",
		},
		{
			name:     "non-interactive: no refresh token asks for a login",
			authInfo: nonInteractive,
			wantErr:  common.ErrLoginRequired,
		},
		{
			name:   "non-interactive: a rejected refresh token is dropped and asks for a login",
			stored: storedToken("old"), idp: idpBehaviour{refreshErr: rejected}, authInfo: nonInteractive,
			wantErr: common.ErrLoginRequired, wantCalls: loginCalls{refresh: 1},
		},
		{
			name:   "non-interactive wins over device code",
			stored: storedToken("old"), idp: idpBehaviour{refreshErr: rejected},
			authInfo: with(func(a *common.AuthInfo) { a.NonInteractive, a.DeviceCode = true, true }),
			wantErr:  common.ErrLoginRequired, wantCalls: loginCalls{refresh: 1},
		},
		{
			name: "an identity provider without HTTPS gets no refresh token and none is stored",
			stored: &tokenstore.Token{
				IdpURL: "http://idp.example/realms/test", ClientID: testClientID, Scopes: testScopes(), RefreshToken: "old",
			},
			authInfo:   with(func(a *common.AuthInfo) { a.IdpURL = "http://idp.example/realms/test" }),
			wantBearer: "Bearer browser", wantCalls: loginCalls{browser: 1}, wantStored: "old",
		},
		{
			name:   "no-refresh uses the browser and leaves the keychain alone",
			stored: storedToken("old"), authInfo: with(func(a *common.AuthInfo) { a.NoRefresh = true }),
			wantBearer: "Bearer browser", wantCalls: loginCalls{browser: 1}, wantStored: "old",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := newMemoryStore(tt.stored)
			store.getErr, store.setErr = tt.getErr, tt.setErr
			calls := loginCalls{}
			service := newTestService(store, tt.idp, &calls)

			creds, err := service.authenticateUser(context.Background(), tt.authInfo)

			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("error = %v, want %v", err, tt.wantErr)
			}
			if tt.wantErr == nil && creds.BearerToken != tt.wantBearer {
				t.Errorf("bearer = %q, want %q", creds.BearerToken, tt.wantBearer)
			}
			if calls != tt.wantCalls {
				t.Errorf("calls = %+v, want %+v", calls, tt.wantCalls)
			}
			if got := store.tokens[testDomain].RefreshToken; got != tt.wantStored {
				t.Errorf("stored refresh token = %q, want %q", got, tt.wantStored)
			}
		})
	}
}

func TestRememberRefreshTokenBindsItToIssuerClientAndScopes(t *testing.T) {
	store := newMemoryStore(nil)
	service := &AuthService{store: store}

	err := service.rememberRefreshToken(common.AuthInfo{
		DomainName: testDomain, IdpURL: testIdpURL + "/", ClientID: testClientID, OidcScopes: testScopes(),
	}, "token")
	if err != nil {
		t.Fatal(err)
	}

	if stored := store.tokens[testDomain]; !stored.IssuedFor(testIdpURL, testClientID, testScopes()) {
		t.Errorf("stored refresh token is bound to %q / %q / %v", stored.IdpURL, stored.ClientID, stored.Scopes)
	}
}

func TestForgetRefreshToken(t *testing.T) {
	tests := []struct {
		name              string
		stored            *tokenstore.Token
		getErr, deleteErr error
		revokeErr         error
		wantRevoked       string
		wantErr           bool
		wantKept          bool
	}{
		{name: "nothing stored"},
		{name: "revoked where it was issued, then deleted", stored: storedToken("token"), wantRevoked: "token"},
		{
			name:   "deleted even when the identity provider refuses",
			stored: storedToken("token"), revokeErr: errors.New("503"), wantRevoked: "token", wantErr: true,
		},
		{
			name:   "a keychain that doesn't answer may still hold the token",
			stored: storedToken("token"), getErr: tokenstore.ErrTimeout, wantErr: true, wantKept: true,
		},
		{
			name:   "a failed delete leaves the token",
			stored: storedToken("token"), deleteErr: errors.New("denied"),
			wantRevoked: "token", wantErr: true, wantKept: true,
		},
		{name: "an unavailable keychain is a warning, not a kept token", getErr: errors.New("no keychain"), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := newMemoryStore(tt.stored)
			store.getErr, store.deleteErr = tt.getErr, tt.deleteErr
			revoked := ""
			service := &AuthService{
				store: store,
				revokeFn: func(_ context.Context, issuedTo common.AuthInfo, refreshToken string) error {
					if issuedTo.IdpURL != testIdpURL || issuedTo.ClientID != testClientID ||
						issuedTo.ClientSecret != "secret" {
						t.Errorf("revoked at %q for client %q with secret %q",
							issuedTo.IdpURL, issuedTo.ClientID, issuedTo.ClientSecret)
					}
					revoked = refreshToken
					return tt.revokeErr
				},
			}

			err := service.forgetRefreshToken(context.Background(), testDomain, "secret")

			if (err != nil) != tt.wantErr {
				t.Errorf("error = %v, want error: %v", err, tt.wantErr)
			}
			if errors.Is(err, ErrRefreshTokenKept) != tt.wantKept {
				t.Errorf("error = %v, want it to report a kept token: %v", err, tt.wantKept)
			}
			if revoked != tt.wantRevoked {
				t.Errorf("revoked %q, want %q", revoked, tt.wantRevoked)
			}
			if _, stillStored := store.tokens[testDomain]; stillStored != tt.wantKept {
				t.Errorf("refresh token still stored: %v, want %v", stillStored, tt.wantKept)
			}
		})
	}
}

type fakeIdp struct {
	*httptest.Server

	pendingPolls   int
	tokenHandler   http.HandlerFunc
	tokenRequests  []url.Values
	deviceRequests []url.Values
	revokeRequests []url.Values
	revokeStatus   int
}

func newFakeIdp(t *testing.T) *fakeIdp {
	t.Helper()
	idp := &fakeIdp{revokeStatus: http.StatusOK}
	mux := http.NewServeMux()
	idp.Server = httptest.NewServer(mux)
	t.Cleanup(idp.Close)

	form := func(r *http.Request) url.Values {
		_ = r.ParseForm()
		return r.PostForm
	}
	writeJSON := func(w http.ResponseWriter, status int, body map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"issuer":                                idp.URL,
			"authorization_endpoint":                idp.URL + "/auth",
			"token_endpoint":                        idp.URL + "/token",
			"device_authorization_endpoint":         idp.URL + "/device",
			"revocation_endpoint":                   idp.URL + "/revoke",
			"jwks_uri":                              idp.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/device", func(w http.ResponseWriter, r *http.Request) {
		idp.deviceRequests = append(idp.deviceRequests, form(r))
		writeJSON(w, http.StatusOK, map[string]any{
			"device_code": "device-code", "user_code": "ABCD-EFGH", "interval": 1, "expires_in": 60,
			"verification_uri":          idp.URL + "/activate",
			"verification_uri_complete": idp.URL + "/activate?user_code=ABCD-EFGH",
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if idp.tokenHandler != nil {
			idp.tokenHandler(w, r)
			return
		}
		request := form(r)
		idp.tokenRequests = append(idp.tokenRequests, request)
		if request.Get("grant_type") == tokenTypeRefreshToken && request.Get("refresh_token") != "good" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": errorCodeInvalidGrant})
			return
		}
		if request.Get("device_code") != "" && idp.pendingPolls > 0 {
			idp.pendingPolls--
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "authorization_pending"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"access_token": "access", "token_type": "Bearer", "expires_in": 60,
			"id_token": "raw-id-token", "refresh_token": "rotated",
		})
	})
	mux.HandleFunc("/revoke", func(w http.ResponseWriter, r *http.Request) {
		idp.revokeRequests = append(idp.revokeRequests, form(r))
		w.WriteHeader(idp.revokeStatus)
	})
	return idp
}

func (idp *fakeIdp) client() *idpClient {
	return &idpClient{
		newProvider: oidc.NewProvider,
		newVerifier: func(*oidc.Provider, string) iVerifier {
			return &mockVerifier{ReturnIDToken: &mockIDToken{}}
		},
		httpClient: idp.Client(),
	}
}

func (idp *fakeIdp) params() common.AuthInfo {
	return common.AuthInfo{IdpURL: idp.URL, ClientID: "client", ClientSecret: "secret", OidcScopes: testScopes()}
}

func TestIdpClientRefresh(t *testing.T) {
	idp := newFakeIdp(t)

	creds, rotated, err := idp.client().refresh(context.Background(), idp.params(), "good")
	if err != nil {
		t.Fatalf("refresh failed: %v", err)
	}
	if got := idp.tokenRequests[0].Get("grant_type"); got != tokenTypeRefreshToken {
		t.Errorf("grant_type = %q, want %s", got, tokenTypeRefreshToken)
	}
	if creds.BearerToken != "Bearer raw-id-token" || rotated != "rotated" {
		t.Errorf("unexpected result: bearer %q, refresh token %q", creds.BearerToken, rotated)
	}

	_, _, err = idp.client().refresh(context.Background(), idp.params(), "revoked")
	if !refreshTokenRejected(err) {
		t.Errorf("a refused refresh token must be reported as rejected, got %v", err)
	}
}

func TestIdpClientRefreshReturnsTheRotatedTokenWithAnUnusableIDToken(t *testing.T) {
	idp := newFakeIdp(t)
	client := idp.client()
	client.newVerifier = func(*oidc.Provider, string) iVerifier {
		return &mockVerifier{ReturnError: errors.New("invalid signature")}
	}

	creds, rotated, err := client.refresh(context.Background(), idp.params(), "good")

	if err == nil || creds != nil {
		t.Errorf("an ID token that can't be verified must fail the refresh, got %v, %v", creds, err)
	}
	if rotated != "rotated" {
		t.Errorf("refresh token = %q, the identity provider has replaced the old one", rotated)
	}
}

func TestRefreshDoesNotFollowARedirectThatRepeatsTheToken(t *testing.T) {
	elsewhere := 0
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere++ }))
	t.Cleanup(other.Close)
	idp := newFakeIdp(t)
	idp.tokenHandler = func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/token", http.StatusTemporaryRedirect)
	}
	client := idp.client()
	client.httpClient = newIdpClient().httpClient

	_, _, err := client.refresh(context.Background(), idp.params(), "good")

	if err == nil || refreshTokenRejected(err) {
		t.Errorf("error = %v, want a failure that keeps the refresh token", err)
	}
	if elsewhere != 0 {
		t.Error("the refresh token was sent to the address the redirect named")
	}
}

func TestRefreshErrorDoesNotQuoteTheResponse(t *testing.T) {
	idp := newFakeIdp(t)
	idp.tokenHandler = func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		http.Error(w, "bad gateway, request was: "+r.PostForm.Encode(), http.StatusBadGateway)
	}

	_, _, err := idp.client().refresh(context.Background(), idp.params(), "good-and-secret")

	if err == nil || strings.Contains(err.Error(), "good-and-secret") || strings.Contains(err.Error(), "secret") {
		t.Errorf("error = %v, want one without the echoed request", err)
	}
}

func TestUsesProtectedTransport(t *testing.T) {
	tests := map[string]bool{
		"https://idp.example/realms/a":   true,
		"http://localhost:8080/realms/a": true,
		"http://127.0.0.1:8080/realms/a": true,
		"http://[::1]:8080/realms/a":     true,
		"http://idp.example/realms/a":    false,
		"http://localhost.example/":      false,
		"idp.example/realms/a":           false,
		"://":                            false,
	}
	for idpURL, want := range tests {
		if got := usesProtectedTransport(idpURL); got != want {
			t.Errorf("usesProtectedTransport(%q) = %v, want %v", idpURL, got, want)
		}
	}
}

func TestRefreshTokenRejected(t *testing.T) {
	tests := map[string]struct {
		err  error
		want bool
	}{
		"invalid_grant":                     {&oauth2.RetrieveError{ErrorCode: errorCodeInvalidGrant}, true},
		"other oauth error keeps the token": {&oauth2.RetrieveError{ErrorCode: "invalid_client"}, false},
		"server error keeps the token": {
			&oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusBadGateway}}, false,
		},
		"network error keeps the token": {errors.New("dial tcp: timeout"), false},
		"no error":                      {nil, false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if got := refreshTokenRejected(tt.err); got != tt.want {
				t.Errorf("refreshTokenRejected = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIdpClientDeviceLogin(t *testing.T) {
	idp := newFakeIdp(t)
	idp.pendingPolls = 1
	var out bytes.Buffer

	creds, err := idp.client().deviceLogin(context.Background(), idp.params(), &out)
	if err != nil {
		t.Fatalf("device login failed: %v", err)
	}
	if creds.BearerToken != "Bearer raw-id-token" || creds.RefreshToken != "rotated" {
		t.Errorf("unexpected credentials: bearer %q, refresh %q", creds.BearerToken, creds.RefreshToken)
	}
	if got := idp.deviceRequests[0].Get("scope"); got != "openid offline_access" {
		t.Errorf("scope = %q, want the configured scopes", got)
	}
	if got := idp.deviceRequests[0].Get("client_secret"); got != "secret" {
		t.Errorf("client_secret = %q, a client with a secret has to authenticate", got)
	}
	if got := idp.tokenRequests[0].Get("device_code"); got != "device-code" {
		t.Errorf("device_code = %q, want the one the identity provider issued", got)
	}
	if got := len(idp.tokenRequests); got != 2 {
		t.Errorf("%d token requests for one pending and one successful poll, want one each", got)
	}
	for _, want := range []string{idp.URL + "/activate?user_code=ABCD-EFGH", "ABCD-EFGH"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("instructions %q don't mention %q", out.String(), want)
		}
	}
}

func TestIdpClientRevoke(t *testing.T) {
	idp := newFakeIdp(t)

	if err := idp.client().revoke(context.Background(), idp.params(), "token"); err != nil {
		t.Fatalf("revoke failed: %v", err)
	}
	got := idp.revokeRequests[0]
	if got.Get("token") != "token" || got.Get("token_type_hint") != tokenTypeRefreshToken ||
		got.Get("client_id") != "client" || got.Get("client_secret") != "secret" {
		t.Errorf("unexpected revocation request: %v", got)
	}

	idp.revokeStatus = http.StatusServiceUnavailable
	if err := idp.client().revoke(context.Background(), idp.params(), "token"); err == nil {
		t.Error("a refused revocation must be an error")
	}
}
