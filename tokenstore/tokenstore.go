// Package tokenstore keeps OIDC refresh tokens in the operating system's keychain.
package tokenstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/zalando/go-keyring"
)

const (
	service = "otc-auth"
	// A locked keychain waits for a person without a limit of its own.
	KeychainTimeout = 2 * time.Second
)

var (
	ErrNotFound = errors.New("no stored refresh token")
	ErrTimeout  = errors.New("the keychain didn't answer in time, it may be locked")
)

type Token struct {
	IdpURL       string   `json:"idp_url"`
	ClientID     string   `json:"client_id"`
	Scopes       []string `json:"scopes"`
	RefreshToken string   `json:"refresh_token"`
}

// IssuedFor reports whether the token came from this identity provider for this client and these scopes.
// A refresh token must never be sent to another identity provider, and it can't widen its scopes.
func (t Token) IssuedFor(idpURL, clientID string, scopes []string) bool {
	return strings.TrimRight(t.IdpURL, "/") == strings.TrimRight(idpURL, "/") &&
		t.ClientID == clientID &&
		slices.Equal(slices.Sorted(slices.Values(t.Scopes)), slices.Sorted(slices.Values(scopes)))
}

type Store interface {
	Get(domainName string) (Token, error)
	Set(domainName string, token Token) error
	Delete(domainName string) error
}

type keychain struct{}

func New() Store {
	return keychain{}
}

// go-keyring passes the name to the macOS security tool line by line.
func checkName(domainName string) error {
	if strings.ContainsFunc(domainName, unicode.IsControl) {
		return errors.New("domain name contains control characters")
	}
	return nil
}

func (keychain) Get(domainName string) (Token, error) {
	if err := checkName(domainName); err != nil {
		return Token{}, err
	}
	value, err := withTimeout(KeychainTimeout, func() (string, error) { return keyring.Get(service, domainName) })
	if errors.Is(err, keyring.ErrNotFound) {
		return Token{}, ErrNotFound
	}
	if err != nil {
		return Token{}, fmt.Errorf("couldn't read from keychain: %w", err)
	}
	var token Token
	if err = json.Unmarshal([]byte(value), &token); err != nil || token.RefreshToken == "" {
		return Token{}, ErrNotFound
	}
	return token, nil
}

func (keychain) Set(domainName string, token Token) error {
	if err := checkName(domainName); err != nil {
		return err
	}
	value, err := json.Marshal(token) //nolint:gosec // the record only goes into the keychain
	if err != nil {
		return err
	}
	_, err = withTimeout(KeychainTimeout, func() (struct{}, error) {
		return struct{}{}, keyring.Set(service, domainName, string(value))
	})
	if err != nil {
		return fmt.Errorf("couldn't write to keychain: %w", err)
	}
	return nil
}

func (keychain) Delete(domainName string) error {
	if err := checkName(domainName); err != nil {
		return err
	}
	_, err := withTimeout(KeychainTimeout, func() (struct{}, error) {
		return struct{}{}, keyring.Delete(service, domainName)
	})
	if err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("couldn't delete from keychain: %w", err)
	}
	return nil
}

// withTimeout abandons a call that doesn't return in time. The call itself can't be cancelled,
// it ends with the process.
func withTimeout[T any](timeout time.Duration, call func() (T, error)) (T, error) {
	type result struct {
		value T
		err   error
	}
	done := make(chan result, 1)
	go func() {
		value, err := call()
		done <- result{value, err}
	}()
	select {
	case r := <-done:
		return r.value, r.err
	case <-time.After(timeout):
		var none T
		return none, ErrTimeout
	}
}
