//nolint:testpackage // whitebox testing
package oidc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"otc-auth/common"
	"otc-auth/common/xheaders"
)

func Test_authenticateWithServiceProvider(t *testing.T) {
	ctx := context.Background()
	authInfo := common.AuthInfo{IdpName: "myidp", AuthProtocol: "oidc", Region: "test-region"}

	expectedToken := &common.TokenResponse{
		Token: struct {
			Secret    string
			ExpiresAt string `json:"expires_at"`
			IssuedAt  string `json:"issued_at"`
			User      struct {
				Domain struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"domain"`
				Name string `json:"name"`
			} `json:"user"`
		}{
			Secret:    "a-very-long-secret",
			ExpiresAt: "2025-01-01T00:00:00Z",
			IssuedAt:  "2024-12-31T23:00:00Z",
			User: struct {
				Domain struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"domain"`
				Name string `json:"name"`
			}{
				Domain: struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				}{
					ID:   "domain123",
					Name: "Default",
				},
				Name: "test-user",
			},
		},
	}

	successBody, err := json.Marshal(expectedToken)
	if err != nil {
		t.Fatalf("Failed to marshal success body: %v", err)
	}

	tests := []struct {
		name            string
		oidcCredentials common.OidcCredentialsResponse
		mockClient      common.HTTPClient
		want            *common.TokenResponse
		wantErrMsg      string
	}{
		{
			name: "Success path with full Bearer token",
			oidcCredentials: common.OidcCredentialsResponse{
				BearerToken: "Bearer real-token",
				Claims: struct {
					PreferredUsername string `json:"preferred_username"`
				}(struct {
					PreferredUsername string
				}{PreferredUsername: "test-user"}),
			},
			mockClient: &mockHTTPClient{
				Response: &http.Response{
					StatusCode: http.StatusOK,
					Status:     fmt.Sprintf("%d %s", http.StatusOK, http.StatusText(http.StatusOK)),
					Header: http.Header{
						xheaders.XSubjectToken: []string{"a-very-long-secret"},
					},
					Body: io.NopCloser(bytes.NewReader(successBody)),
				},
				Error: nil,
			},
			want:       expectedToken,
			wantErrMsg: "",
		},
		{
			name: "Success path with token needing 'Bearer ' prefix",
			oidcCredentials: common.OidcCredentialsResponse{
				BearerToken: "raw-token-no-prefix",
				Claims: struct {
					PreferredUsername string `json:"preferred_username"`
				}(struct {
					PreferredUsername string
				}{PreferredUsername: "test-user"}),
			},
			mockClient: &mockHTTPClient{
				Response: &http.Response{
					StatusCode: http.StatusOK,
					Status:     fmt.Sprintf("%d %s", http.StatusOK, http.StatusText(http.StatusOK)),
					Header: http.Header{
						xheaders.XSubjectToken: []string{"a-very-long-secret"},
					},
					Body: io.NopCloser(bytes.NewReader(successBody)),
				},
				Error: nil,
			},
			want:       expectedToken,
			wantErrMsg: "",
		},
		{
			name:            "Failure when client.MakeRequest fails",
			oidcCredentials: common.OidcCredentialsResponse{BearerToken: "any-token"},
			mockClient: &mockHTTPClient{
				Response: nil,
				Error:    errors.New("network connection refused"),
			},
			want:       nil,
			wantErrMsg: "couldn't make request: network connection refused",
		},
		{
			name:            "Failure when response body is unparsable",
			oidcCredentials: common.OidcCredentialsResponse{BearerToken: "any-token"},
			mockClient: &mockHTTPClient{
				Response: &http.Response{
					StatusCode: http.StatusOK,
					Status:     fmt.Sprintf("%d %s", http.StatusOK, http.StatusText(http.StatusOK)),
					Header: http.Header{
						xheaders.XSubjectToken: []string{"the-real-unscoped-token"},
					},
					Body: io.NopCloser(strings.NewReader("{not-valid-json]")),
				},
				Error: nil,
			},
			want:       nil,
			wantErrMsg: "couldn't get cloud credentials from response",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, authErr := authenticateWithServiceProvider(ctx, tt.oidcCredentials, authInfo, tt.mockClient)

			if tt.wantErrMsg != "" {
				if authErr == nil {
					t.Fatalf("authenticateWithServiceProvider() error = nil, wantErr %q", tt.wantErrMsg)
				}

				if !strings.Contains(authErr.Error(), tt.wantErrMsg) {
					t.Errorf("authenticateWithServiceProvider() error = %q, wantErrMsg to contain %q", authErr.Error(), tt.wantErrMsg)
				}
			} else if authErr != nil {
				t.Fatalf("authenticateWithServiceProvider() unexpected error = %v", authErr)
			}

			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("authenticateWithServiceProvider() got = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_authenticateWithServiceProviderRetriesBadRequests(t *testing.T) {
	exchangeRetryWait = time.Nanosecond
	t.Cleanup(func() { exchangeRetryWait = time.Second })
	authInfo := common.AuthInfo{IdpName: "myidp", AuthProtocol: "oidc", Region: "test-region"}
	rejection := `{"error":{"code":400,"message":"Request parameter 'id token' is invalid.","title":"Bad Request"}}`
	respond := func(status int) *http.Response {
		header := http.Header{}
		body := rejection
		if status == http.StatusCreated {
			header.Set(xheaders.XSubjectToken, "a-very-long-secret")
			body = `{"token":{}}`
		}
		return &http.Response{
			StatusCode: status, Status: fmt.Sprintf("%d %s", status, http.StatusText(status)),
			Header: header, Body: io.NopCloser(strings.NewReader(body)),
		}
	}
	tests := []struct {
		name      string
		statuses  []int
		wantCalls int
		wantErr   bool
	}{
		{"succeeds after one rejection", []int{400, 201}, 2, false},
		{"fails after four rejections", []int{400, 400, 400, 400, 201}, 4, true},
		{"does not retry other errors", []int{401, 201}, 1, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			client := &mockHTTPClient{MakeRequestFunc: func(*http.Request) (*http.Response, error) {
				calls++
				return respond(tt.statuses[calls-1]), nil
			}}

			_, err := authenticateWithServiceProvider(context.Background(),
				common.OidcCredentialsResponse{BearerToken: "any-token"}, authInfo, client)

			if (err != nil) != tt.wantErr {
				t.Errorf("error = %v, want error: %v", err, tt.wantErr)
			}
			if calls != tt.wantCalls {
				t.Errorf("calls = %d, want %d", calls, tt.wantCalls)
			}
		})
	}
}

func TestAuthenticateAndGetUnscopedToken(t *testing.T) {
	ctx := context.Background()
	mockOidcCreds := &common.OidcCredentialsResponse{BearerToken: "oidc-token"}
	expectedTokenResponse := &common.TokenResponse{
		Token: struct {
			Secret    string
			ExpiresAt string `json:"expires_at"`
			IssuedAt  string `json:"issued_at"`
			User      struct {
				Domain struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"domain"`
				Name string `json:"name"`
			} `json:"user"`
		}{
			Secret:    "a-very-long-secret",
			ExpiresAt: "2025-01-01T00:00:00Z",
			IssuedAt:  "2024-12-31T23:00:00Z",
			User: struct {
				Domain struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"domain"`
				Name string `json:"name"`
			}{
				Domain: struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				}{
					ID:   "domain123",
					Name: "Default",
				},
				Name: "test-user",
			},
		},
	}

	tests := []struct {
		name        string
		authInfo    common.AuthInfo
		authService *AuthService
		want        *common.TokenResponse
		wantErrMsg  string
	}{
		{
			name:     "Success path for user authentication",
			authInfo: common.AuthInfo{IsServiceAccount: false, NoRefresh: true},
			authService: &AuthService{
				authUserFn: func(common.AuthInfo, context.Context) (*common.OidcCredentialsResponse, error) {
					return mockOidcCreds, nil
				},
				authTokenExchangeFn: func(context.Context,
					common.OidcCredentialsResponse, common.AuthInfo, common.HTTPClient,
				) (*common.TokenResponse, error) {
					return expectedTokenResponse, nil
				},
			},
			want:       expectedTokenResponse,
			wantErrMsg: "",
		},
		{
			name:     "Success path for service account authentication",
			authInfo: common.AuthInfo{IsServiceAccount: true},
			authService: &AuthService{
				authServiceAccountFn: func(context.Context,
					common.AuthInfo, common.HTTPClient,
				) (*common.OidcCredentialsResponse, error) {
					return mockOidcCreds, nil
				},
				authTokenExchangeFn: func(context.Context,
					common.OidcCredentialsResponse, common.AuthInfo, common.HTTPClient,
				) (*common.TokenResponse, error) {
					return expectedTokenResponse, nil
				},
			},
			want:       expectedTokenResponse,
			wantErrMsg: "",
		},
		{
			name:     "Failure on user authentication step",
			authInfo: common.AuthInfo{IsServiceAccount: false, NoRefresh: true},
			authService: &AuthService{
				authUserFn: func(common.AuthInfo, context.Context) (*common.OidcCredentialsResponse, error) {
					return nil, errors.New("user login failed")
				},
			},
			want:       nil,
			wantErrMsg: "user login failed",
		},
		{
			name:     "Failure on service provider token exchange step",
			authInfo: common.AuthInfo{IsServiceAccount: false, NoRefresh: true},
			authService: &AuthService{
				authUserFn: func(common.AuthInfo, context.Context) (*common.OidcCredentialsResponse, error) {
					return mockOidcCreds, nil
				},
				authTokenExchangeFn: func(context.Context,
					common.OidcCredentialsResponse, common.AuthInfo, common.HTTPClient,
				) (*common.TokenResponse, error) {
					return nil, errors.New("service provider rejected token")
				},
			},
			want:       nil,
			wantErrMsg: "service provider rejected token",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.authService.authenticate(ctx, tt.authInfo)

			if tt.wantErrMsg != "" {
				if err == nil {
					t.Fatalf("run() error = nil, wantErr %q", tt.wantErrMsg)
				}
				if err.Error() != tt.wantErrMsg {
					t.Errorf("run() error = %q, wantErrMsg %q", err.Error(), tt.wantErrMsg)
				}
			} else if err != nil {
				t.Fatalf("run() unexpected error = %v", err)
			}

			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("run() got = %v, want %v", got, tt.want)
			}
		})
	}
}
