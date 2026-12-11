// Package auth handles web-UI authentication: it delegates sign-in to an external
// OIDC provider, manages the signed session cookie, and guards protected pages.
// Update ingestion (POST /handler) authenticates by token instead and bypasses
// this layer entirely.
package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/gorilla/sessions"
	"golang.org/x/oauth2"

	"github.com/ydethe/webprogress/internal/config"
	"github.com/ydethe/webprogress/internal/storage"
)

const sessionName = "webprogress_session"

// NoAuthSub is the fixed user identity used when the server runs with
// authentication disabled (the --noauth flag). Every request is treated as this
// local user, and ingested updates are routed to it without a token.
const NoAuthSub = "noauth-local"

// noAuthUser is the stand-in identity returned for every request in no-auth mode.
var noAuthUser = User{Sub: NoAuthSub, Email: "local@localhost", Name: "Local (no auth)"}

// unrestricted paths bypass the session guard. The ingest and health endpoints
// self-authenticate or are intentionally public; the login round-trip routes
// must be reachable while signed out.
var unrestricted = map[string]bool{
	"/login":   true,
	"/auth":    true,
	"/logout":  true,
	"/handler": true,
	"/health":  true,
	"/version": true,
}

// User is the identity stored in the session after a successful sign-in.
type User struct {
	Sub   string
	Email string
	Name  string
}

// Auth bundles the OIDC client, session store, and user persistence. In no-auth
// mode (noAuth true) the OIDC fields are unused: every request is the local
// NoAuthUser and the page guard is bypassed.
type Auth struct {
	cfg      *config.Settings
	store    *storage.Store
	cookies  *sessions.CookieStore
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	noAuth   bool
}

// newCookieStore builds the signed session-cookie store shared by both modes.
func newCookieStore(cfg *config.Settings) *sessions.CookieStore {
	cookies := sessions.NewCookieStore([]byte(cfg.SessionSecret))
	cookies.Options = &sessions.Options{
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   7 * 24 * 60 * 60, // one week
	}
	return cookies
}

// NewNoAuth builds an Auth with authentication disabled: no OIDC provider is
// discovered, so it needs no OIDC configuration. It still carries a cookie store
// for one-time flash messages. For testing only.
func NewNoAuth(cfg *config.Settings, store *storage.Store) *Auth {
	return &Auth{
		cfg:     cfg,
		store:   store,
		cookies: newCookieStore(cfg),
		noAuth:  true,
	}
}

// NoAuth reports whether authentication is disabled. A nil Auth reports false,
// so a partially-constructed server (as in some tests) enforces auth by default.
func (a *Auth) NoAuth() bool { return a != nil && a.noAuth }

// New builds an Auth by discovering the OIDC provider from its metadata URL.
func New(ctx context.Context, cfg *config.Settings, store *storage.Store) (*Auth, error) {
	issuer, err := discoverIssuer(ctx, cfg.OIDCServerMetadataURL)
	if err != nil {
		return nil, err
	}
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, err
	}

	return &Auth{
		cfg:     cfg,
		store:   store,
		cookies: newCookieStore(cfg),
		oauth: oauth2.Config{
			ClientID:     cfg.OIDCClientID,
			ClientSecret: cfg.OIDCClientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  cfg.RedirectURI(),
			Scopes:       cfg.Scopes(),
		},
		verifier: provider.Verifier(&oidc.Config{ClientID: cfg.OIDCClientID}),
	}, nil
}

// discoverIssuer reads the issuer advertised by the provider's discovery
// document. The issuer must match the document byte-for-byte (go-oidc checks it
// strictly), and providers differ on trailing slashes — Authentik's ends with
// "/" — so it cannot be reliably derived by trimming the metadata URL.
func discoverIssuer(ctx context.Context, metadataURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metadataURL, nil)
	if err != nil {
		return "", fmt.Errorf("oidc metadata request: %w", err)
	}
	client := http.DefaultClient
	if c, ok := ctx.Value(oauth2.HTTPClient).(*http.Client); ok && c != nil {
		client = c
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("oidc metadata fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("oidc metadata fetch %s: %s", metadataURL, resp.Status)
	}
	var doc struct {
		Issuer string `json:"issuer"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return "", fmt.Errorf("oidc metadata decode: %w", err)
	}
	if doc.Issuer == "" {
		return "", fmt.Errorf("oidc metadata %s has no issuer", metadataURL)
	}
	return doc.Issuer, nil
}

// Login begins sign-in: it stashes a fresh state and nonce in the session and
// redirects the browser to the provider's authorization endpoint.
func (a *Auth) Login(w http.ResponseWriter, r *http.Request) {
	if a.noAuth {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	session := a.session(r)
	state := randomString()
	nonce := randomString()
	session.Values["oauth_state"] = state
	session.Values["oauth_nonce"] = nonce
	if err := session.Save(r, w); err != nil {
		slog.Error("save session failed", "err", err)
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, a.oauth.AuthCodeURL(state, oidc.Nonce(nonce)), http.StatusFound)
}

// Callback is the provider's redirect target. It verifies the exchange, upserts
// the user, marks the session authenticated, and returns to the dashboard.
func (a *Auth) Callback(w http.ResponseWriter, r *http.Request) {
	if a.noAuth {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	ctx := r.Context()
	session := a.session(r)

	wantState, _ := session.Values["oauth_state"].(string)
	if wantState == "" || r.URL.Query().Get("state") != wantState {
		slog.Warn("oidc callback: invalid oauth state", "remote", r.RemoteAddr)
		http.Error(w, "invalid oauth state", http.StatusBadRequest)
		return
	}

	oauth2Token, err := a.oauth.Exchange(ctx, r.URL.Query().Get("code"))
	if err != nil {
		slog.Error("oidc callback: token exchange failed", "err", err)
		http.Error(w, "token exchange failed", http.StatusBadGateway)
		return
	}
	rawIDToken, ok := oauth2Token.Extra("id_token").(string)
	if !ok {
		slog.Error("oidc callback: no id_token in response")
		http.Error(w, "no id_token in response", http.StatusBadGateway)
		return
	}
	idToken, err := a.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		slog.Error("oidc callback: id_token verification failed", "err", err)
		http.Error(w, "id_token verification failed", http.StatusBadGateway)
		return
	}
	wantNonce, _ := session.Values["oauth_nonce"].(string)
	if idToken.Nonce != wantNonce {
		slog.Warn("oidc callback: invalid id_token nonce", "remote", r.RemoteAddr)
		http.Error(w, "invalid id_token nonce", http.StatusBadRequest)
		return
	}

	var claims struct {
		Sub               string `json:"sub"`
		Email             string `json:"email"`
		Name              string `json:"name"`
		PreferredUsername string `json:"preferred_username"`
	}
	if err := idToken.Claims(&claims); err != nil {
		slog.Error("oidc callback: cannot read id_token claims", "err", err)
		http.Error(w, "cannot read id_token claims", http.StatusBadGateway)
		return
	}
	name := firstNonEmpty(claims.Name, claims.PreferredUsername, claims.Email, claims.Sub)

	if err := a.store.UpsertUser(ctx, claims.Sub, claims.Email, name); err != nil {
		slog.Error("oidc callback: cannot persist user", "err", err)
		http.Error(w, "cannot persist user", http.StatusInternalServerError)
		return
	}

	delete(session.Values, "oauth_state")
	delete(session.Values, "oauth_nonce")
	session.Values["authenticated"] = true
	session.Values["sub"] = claims.Sub
	session.Values["email"] = claims.Email
	session.Values["name"] = name
	if err := session.Save(r, w); err != nil {
		slog.Error("save session failed", "err", err)
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusFound)
}

// Logout clears the local session and returns to login. It does not sign the user
// out of the provider.
func (a *Auth) Logout(w http.ResponseWriter, r *http.Request) {
	if a.noAuth {
		// There is no session to clear; logging out is a no-op in no-auth mode.
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	session := a.session(r)
	session.Options.MaxAge = -1
	if err := session.Save(r, w); err != nil {
		slog.Error("save session failed", "err", err)
	}
	http.Redirect(w, r, "/login", http.StatusFound)
}

// CurrentUser returns the signed-in user for a request, or (zero, false).
func (a *Auth) CurrentUser(r *http.Request) (User, bool) {
	if a.noAuth {
		return noAuthUser, true
	}
	session := a.session(r)
	if auth, _ := session.Values["authenticated"].(bool); !auth {
		return User{}, false
	}
	sub, _ := session.Values["sub"].(string)
	email, _ := session.Values["email"].(string)
	name, _ := session.Values["name"].(string)
	return User{Sub: sub, Email: email, Name: name}, true
}

// Flash stores a one-time message in the session, surfaced once by PopFlash.
func (a *Auth) Flash(w http.ResponseWriter, r *http.Request, key, value string) {
	session := a.session(r)
	session.AddFlash(value, key)
	if err := session.Save(r, w); err != nil {
		slog.Error("save session failed", "err", err)
	}
}

// PopFlash returns and clears a one-time message stored under key.
func (a *Auth) PopFlash(w http.ResponseWriter, r *http.Request, key string) string {
	session := a.session(r)
	flashes := session.Flashes(key)
	if len(flashes) == 0 {
		return ""
	}
	if err := session.Save(r, w); err != nil {
		slog.Error("save session failed", "err", err)
	}
	if v, ok := flashes[0].(string); ok {
		return v
	}
	return ""
}

// Middleware redirects unauthenticated requests for protected paths to /login.
// Unrestricted routes and static assets are always allowed.
func (a *Auth) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.noAuth {
			next.ServeHTTP(w, r)
			return
		}
		if _, ok := a.CurrentUser(r); ok {
			next.ServeHTTP(w, r)
			return
		}
		if unrestricted[r.URL.Path] || strings.HasPrefix(r.URL.Path, "/static/") {
			next.ServeHTTP(w, r)
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	})
}

func randomString() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failures are not recoverable; surface loudly rather than
		// issuing a predictable value.
		slog.Error("crypto/rand failed", "err", err)
		os.Exit(1)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// session returns the request's session. A cookie that fails to decode (e.g.
// signed with a previous SESSION_SECRET) is logged and replaced by a fresh one.
func (a *Auth) session(r *http.Request) *sessions.Session {
	session, err := a.cookies.Get(r, sessionName)
	if err != nil {
		slog.Warn("invalid session cookie", "remote", r.RemoteAddr, "err", err)
	}
	return session
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
