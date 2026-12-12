package zorxauth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"imuslab.com/zoraxy/mod/database"
)

// newTestGateway creates an AuthRouter backed by a temporary database with the
// auth gateway enabled and a single user that is allowed to access all hosts.
func newTestGateway(t *testing.T) (*AuthRouter, *GatewayServer) {
	t.Helper()
	db, err := database.NewDatabase(filepath.Join(t.TempDir(), "zorxauth_test.db"), database.GetRecommendedBackendType())
	if err != nil {
		t.Fatalf("unable to create test database: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	db.NewTable(DB_USERS_TABLE)

	options := getDefaultOptions()
	options.EnableAuthGateway = true
	ar := &AuthRouter{
		Database: db,
		Options:  options,
	}
	if err := db.Write(DB_USERS_TABLE, ar.userDbKey("alice"), &User{ID: "alice-id", Username: "alice"}); err != nil {
		t.Fatalf("unable to write test user: %v", err)
	}
	return ar, NewGatewayServer(ar)
}

func fastPathRedirect(t *testing.T, ar *AuthRouter, gs *GatewayServer, rememberMe bool) *url.URL {
	t.Helper()
	token := "gateway-session-token"
	ar.gatewaySessionStore.Store(token, &GatewaySession{
		Username:   "alice",
		Expiry:     time.Now().Add(time.Hour),
		RememberMe: rememberMe,
	})

	req := httptest.NewRequest(http.MethodGet, "/?redirect="+url.QueryEscape("https://app-b.example.com/"), nil)
	req.AddCookie(&http.Cookie{Name: ar.Options.CookieName, Value: token})
	rec := httptest.NewRecorder()
	gs.handleAuthPage(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("expected status %d, got %d (body: %s)", http.StatusSeeOther, rec.Code, rec.Body.String())
	}
	location, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("invalid Location header %q: %v", rec.Header().Get("Location"), err)
	}
	if location.Host != "app-b.example.com" || location.Query().Get("session_id") == "" {
		t.Fatalf("unexpected session set redirect: %s", location.String())
	}
	return location
}

func TestHandleAuthPageFastPathCarriesRememberMe(t *testing.T) {
	ar, gs := newTestGateway(t)
	location := fastPathRedirect(t, ar, gs, true)
	if got := location.Query().Get("remember_me"); got != "true" {
		t.Fatalf("expected remember_me=true in session set redirect, got %q (%s)", got, location.String())
	}
}

// storedGatewaySession returns the gateway session currently stored for the
// token used by fastPathRedirect.
func storedGatewaySession(t *testing.T, ar *AuthRouter) *GatewaySession {
	t.Helper()
	sessionData, exists := ar.gatewaySessionStore.Load("gateway-session-token")
	if !exists {
		t.Fatalf("gateway session was not found in the session store")
	}
	gatewaySession, ok := sessionData.(*GatewaySession)
	if !ok {
		t.Fatalf("unexpected gateway session type %T", sessionData)
	}
	return gatewaySession
}

func TestHandleAuthPageFastPathRenewsRememberMeSessionWithRememberMeDuration(t *testing.T) {
	ar, gs := newTestGateway(t)
	before := time.Now()
	fastPathRedirect(t, ar, gs, true)

	session := storedGatewaySession(t, ar)
	minExpiry := before.Add(time.Duration(ar.Options.CookieDurationRememberMe) * time.Second)
	if session.Expiry.Before(minExpiry) {
		t.Fatalf("expected remembered gateway session to be renewed for at least %ds, got expiry %s (now %s)",
			ar.Options.CookieDurationRememberMe, session.Expiry, before)
	}
	if !session.RememberMe {
		t.Fatalf("expected gateway session to keep RememberMe after renewal")
	}
}

func TestHandleAuthPageFastPathRenewsPlainSessionWithCookieDuration(t *testing.T) {
	ar, gs := newTestGateway(t)
	before := time.Now()
	fastPathRedirect(t, ar, gs, false)

	session := storedGatewaySession(t, ar)
	minExpiry := before.Add(time.Duration(ar.Options.CookieDuration) * time.Second)
	maxExpiry := time.Now().Add(time.Duration(ar.Options.CookieDuration) * time.Second)
	if session.Expiry.Before(minExpiry) || session.Expiry.After(maxExpiry) {
		t.Fatalf("expected plain gateway session to be renewed for %ds, got expiry %s (now %s)",
			ar.Options.CookieDuration, session.Expiry, before)
	}
}

func TestHandleAuthPageFastPathWithoutRememberMe(t *testing.T) {
	ar, gs := newTestGateway(t)
	location := fastPathRedirect(t, ar, gs, false)
	if _, present := location.Query()["remember_me"]; present {
		t.Fatalf("did not expect remember_me in session set redirect, got %s", location.String())
	}
}

func TestGatewayRoutesCustomAssets(t *testing.T) {
	ar, _ := newCustomAssetTestRouter(t)
	gs := NewGatewayServer(ar)

	req := httptest.NewRequest(http.MethodGet, "/assets/custom/logo.png", nil)
	rec := httptest.NewRecorder()
	gs.mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("got status %d, want 200", rec.Code)
	}
}

// TestHandleUserPortalUsesCustomTemplate verifies that user.html in the
// configured ZorxAuth directory replaces the embedded page without changing
// the user portal API or authentication flow.
func TestHandleUserPortalUsesCustomTemplate(t *testing.T) {
	ar, gs := newTestGateway(t)
	ar.Options.ConfigFolderPath = t.TempDir()
	customPage := "<!doctype html><title>Portail personnalisé</title>"
	if err := os.WriteFile(filepath.Join(ar.Options.ConfigFolderPath, "user.html"), []byte(customPage), 0600); err != nil {
		t.Fatalf("unable to write custom user page: %v", err)
	}

	const token = "user-portal-test-session"
	ar.gatewaySessionStore.Store(token, &GatewaySession{Username: "alice", UserID: "alice-id", Expiry: time.Now().Add(time.Hour)})
	req := httptest.NewRequest(http.MethodGet, "/user", nil)
	req.AddCookie(&http.Cookie{Name: ar.Options.CookieName, Value: token})
	rec := httptest.NewRecorder()

	gs.handleUserPortal(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("got status %d, want %d", rec.Code, http.StatusOK)
	}
	if got := rec.Body.String(); got != customPage {
		t.Fatalf("got custom page %q, want %q", got, customPage)
	}
}

// TestHandleUserPortalFallsBackToEmbeddedTemplate ensures the embedded
// user.html remains the default when no override is installed.
func TestHandleUserPortalFallsBackToEmbeddedTemplate(t *testing.T) {
	ar, gs := newTestGateway(t)
	ar.Options.ConfigFolderPath = t.TempDir()

	const token = "user-portal-fallback-session"
	ar.gatewaySessionStore.Store(token, &GatewaySession{Username: "alice", UserID: "alice-id", Expiry: time.Now().Add(time.Hour)})
	req := httptest.NewRequest(http.MethodGet, "/user", nil)
	req.AddCookie(&http.Cookie{Name: ar.Options.CookieName, Value: token})
	rec := httptest.NewRecorder()

	gs.handleUserPortal(rec, req)

	if got := rec.Body.String(); got != string(userPortalHTML) {
		t.Fatal("expected the unchanged embedded user portal page when no override exists")
	}
}

// TestHandleLogoutUsesCustomTemplate verifies the existing logout template
// override and confirms that the username placeholder is still escaped.
func TestHandleLogoutUsesCustomTemplate(t *testing.T) {
	ar, gs := newTestGateway(t)
	ar.Options.ConfigFolderPath = t.TempDir()
	customPage := "<p>Déconnexion de {{username}}</p>"
	if err := os.WriteFile(filepath.Join(ar.Options.ConfigFolderPath, "logout.html"), []byte(customPage), 0600); err != nil {
		t.Fatalf("unable to write custom logout page: %v", err)
	}

	const token = "logout-test-session"
	ar.gatewaySessionStore.Store(token, &GatewaySession{Username: "alice", UserID: "alice-id", Expiry: time.Now().Add(time.Hour)})
	req := httptest.NewRequest(http.MethodGet, "/logout", nil)
	req.AddCookie(&http.Cookie{Name: ar.Options.CookieName, Value: token})
	rec := httptest.NewRecorder()

	gs.handleLogout(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("got status %d, want %d", rec.Code, http.StatusOK)
	}
	if got, want := rec.Body.String(), "<p>Déconnexion de alice</p>"; got != want {
		t.Fatalf("got custom logout page %q, want %q", got, want)
	}
}

// TestHandleLogoutFallsBackToEmbeddedTemplate ensures the embedded logout page
// remains the default when no override is installed.
func TestHandleLogoutFallsBackToEmbeddedTemplate(t *testing.T) {
	ar, gs := newTestGateway(t)
	ar.Options.ConfigFolderPath = t.TempDir()

	const token = "logout-fallback-session"
	ar.gatewaySessionStore.Store(token, &GatewaySession{Username: "alice", UserID: "alice-id", Expiry: time.Now().Add(time.Hour)})
	req := httptest.NewRequest(http.MethodGet, "/logout", nil)
	req.AddCookie(&http.Cookie{Name: ar.Options.CookieName, Value: token})
	rec := httptest.NewRecorder()

	gs.handleLogout(rec, req)

	want := strings.ReplaceAll(string(logoutHTML), "{{username}}", "alice")
	if got := rec.Body.String(); got != want {
		t.Fatal("expected the unchanged embedded logout page when no override exists")
	}
}

func TestRenamedUserGatewaySessionKeepsRememberMe(t *testing.T) {
	ar, _ := newTestGateway(t)
	// The session still holds the name the user had before being renamed to "alice"
	ar.gatewaySessionStore.Store("gateway-session-token", &GatewaySession{
		Username:   "alice-old",
		UserID:     "alice-id",
		Expiry:     time.Now().Add(time.Hour),
		RememberMe: true,
	})

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: ar.Options.CookieName, Value: "gateway-session-token"})
	if user := ar.getSSOSessionUser(req); user == nil || user.Username != "alice" {
		t.Fatalf("expected session to resolve to alice, got %+v", user)
	}

	session := storedGatewaySession(t, ar)
	if session.Username != "alice" || !session.RememberMe {
		t.Fatalf("expected refreshed username with RememberMe kept, got %+v", session)
	}
}
