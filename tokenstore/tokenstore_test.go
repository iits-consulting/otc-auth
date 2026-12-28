//nolint:testpackage //whitebox testing
package tokenstore

import (
	"errors"
	"io/fs"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
)

func TestKeychainStoresOneTokenPerDomain(t *testing.T) {
	keyring.MockInit()
	store := New()
	token := Token{
		IdpURL: "https://idp.example/realms/a", ClientID: "client", Scopes: []string{"openid"}, RefreshToken: "secret",
	}

	if _, err := store.Get("domain"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty keychain: error = %v, want ErrNotFound", err)
	}
	if err := store.Set("domain", token); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Get("domain"); err != nil || !reflect.DeepEqual(got, token) {
		t.Errorf("Get = %+v, %v, want what was stored", got, err)
	}
	if _, err := store.Get("other-domain"); !errors.Is(err, ErrNotFound) {
		t.Errorf("other domain: error = %v, want ErrNotFound", err)
	}

	for range 2 {
		if err := store.Delete("domain"); err != nil {
			t.Errorf("Delete = %v, deleting twice must not fail", err)
		}
	}
	if _, err := store.Get("domain"); !errors.Is(err, ErrNotFound) {
		t.Errorf("after Delete: error = %v, want ErrNotFound", err)
	}
}

func TestKeychainEntryInAnotherFormatCountsAsMissing(t *testing.T) {
	keyring.MockInit()
	if err := keyring.Set(service, "domain", "not-a-record"); err != nil {
		t.Fatal(err)
	}

	if _, err := New().Get("domain"); !errors.Is(err, ErrNotFound) {
		t.Errorf("error = %v, want ErrNotFound", err)
	}
}

func TestKeychainFailureIsNotAMissingToken(t *testing.T) {
	keyring.MockInitWithError(errors.New("no keychain on this machine"))
	store := New()

	if _, err := store.Get("domain"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Get error = %v, want the keychain's failure", err)
	}
	if err := store.Set("domain", Token{RefreshToken: "secret"}); err == nil {
		t.Error("Set must report the keychain's failure")
	}
	if err := store.Delete("domain"); err == nil {
		t.Error("Delete must report the keychain's failure")
	}
}

func TestIssuedFor(t *testing.T) {
	token := Token{IdpURL: "https://idp.example/realms/a", ClientID: "client", Scopes: []string{"openid", "email"}}
	tests := map[string]struct {
		idpURL, clientID string
		scopes           []string
		want             bool
	}{
		"same login":              {"https://idp.example/realms/a", "client", []string{"openid", "email"}, true},
		"trailing slash":          {"https://idp.example/realms/a/", "client", []string{"openid", "email"}, true},
		"scopes in another order": {"https://idp.example/realms/a", "client", []string{"email", "openid"}, true},
		"another realm":           {"https://idp.example/realms/b", "client", []string{"openid", "email"}, false},
		"another host":            {"https://idp.example.org/realms/a", "client", []string{"openid", "email"}, false},
		"another client":          {"https://idp.example/realms/a", "other", []string{"openid", "email"}, false},
		"more scopes":             {"https://idp.example/realms/a", "client", []string{"openid", "email", "x"}, false},
		"fewer scopes":            {"https://idp.example/realms/a", "client", []string{"openid"}, false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if got := token.IssuedFor(tt.idpURL, tt.clientID, tt.scopes); got != tt.want {
				t.Errorf("IssuedFor = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestWithTimeoutGivesUpOnAKeychainThatWaitsForAPerson(t *testing.T) {
	unlock := make(chan struct{})
	t.Cleanup(func() { close(unlock) })

	_, err := withTimeout(10*time.Millisecond, func() (string, error) {
		<-unlock
		return "too late", nil
	})

	if !errors.Is(err, ErrTimeout) {
		t.Errorf("error = %v, want ErrTimeout", err)
	}
}

func TestWithLockUsesALockFileOfThisUser(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))
	t.Setenv("LocalAppData", home)

	called := false
	if err := WithLock(func() error { called = true; return nil }); err != nil || !called {
		t.Errorf("WithLock = %v, called: %v", err, called)
	}
	found := false
	_ = filepath.WalkDir(home, func(path string, _ fs.DirEntry, _ error) error {
		found = found || strings.HasSuffix(path, "tokenstore.lock")
		return nil
	})
	if !found {
		t.Error("no lock file in the user's cache directory")
	}
}

func TestWithLockNeedsACacheDirectoryOfThisUser(t *testing.T) {
	for _, name := range []string{"HOME", "XDG_CACHE_HOME", "LocalAppData"} {
		t.Setenv(name, "")
	}

	called := false
	if err := WithLock(func() error { called = true; return nil }); err == nil || called {
		t.Errorf("WithLock = %v, called: %v; a lock anywhere else could be planted by another user", err, called)
	}
}

func TestKeychainRefusesNamesWithControlCharacters(t *testing.T) {
	keyring.MockInit()
	store := New()
	const name = "domain\nadd-generic-password"

	if _, err := store.Get(name); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Get error = %v, want a refusal", err)
	}
	if err := store.Set(name, Token{RefreshToken: "secret"}); err == nil {
		t.Error("Set must refuse the name")
	}
	if err := store.Delete(name); err == nil {
		t.Error("Delete must refuse the name")
	}
}
