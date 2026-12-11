// Package config loads the server's runtime settings from WEBPROGRESS_*
// environment variables (and an optional .env file), mirroring the Python
// pydantic-settings configuration.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"strconv"
	"strings"

	"github.com/joho/godotenv"

	"github.com/ydethe/webprogress/internal/notify"
)

// Settings holds OIDC, session, storage, and default notification configuration.
type Settings struct {
	OIDCClientID          string
	OIDCClientSecret      string
	OIDCServerMetadataURL string
	OIDCScope             string
	BaseURL               string
	SessionSecret         string
	DBPath                string

	// DefaultUpdateIntervalSeconds is the expected interval (seconds) between a
	// task's updates that the server assumes until it has observed the task's own
	// cadence — i.e. for the very first update, before two updates have been seen.
	// From it the dashboard derives the silence thresholds (stall at twice the
	// interval, dead at ten times) so even a task that reports once and dies is
	// eventually aged out. Once the server has seen the task report twice it uses
	// the observed cadence instead. Set to 0 to disable the fallback: a task is
	// then only judged once its cadence is known.
	DefaultUpdateIntervalSeconds float64

	// Notify* provide the server-wide default notification channel. They are
	// used only for a user who has not saved their own settings, which always
	// take precedence (see storage and server.effectiveNotify).
	NotifyChannel         string
	NotifyPushoverToken   string
	NotifyPushoverUser    string
	NotifySlackWebhookURL string
	NotifyWebhookURL      string
	NotifyWebhookHeader   string // optional "Name: Value" header for the custom webhook
	NotifyStallSeconds    int
}

// Load reads settings from the environment, after best-effort loading a .env
// file in the working directory (absent .env is not an error). Defaults match
// sample.env.
func Load() *Settings {
	// godotenv does not overwrite existing env vars, matching pydantic-settings
	// precedence (real environment wins over the file).
	if err := godotenv.Load(); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("load .env failed", "err", err)
	}

	return &Settings{
		OIDCClientID:          env("WEBPROGRESS_OIDC_CLIENT_ID", ""),
		OIDCClientSecret:      env("WEBPROGRESS_OIDC_CLIENT_SECRET", ""),
		OIDCServerMetadataURL: env("WEBPROGRESS_OIDC_SERVER_METADATA_URL", ""),
		OIDCScope:             env("WEBPROGRESS_OIDC_SCOPE", "openid email profile"),
		BaseURL:               env("WEBPROGRESS_BASE_URL", "http://127.0.0.1:8775"),
		SessionSecret:         env("WEBPROGRESS_SESSION_SECRET", "change-me"),
		DBPath:                env("WEBPROGRESS_DB_PATH", "webprogress.db"),

		DefaultUpdateIntervalSeconds: envFloat("WEBPROGRESS_DEFAULT_UPDATE_INTERVAL_SECONDS", 30),

		NotifyChannel:         env("WEBPROGRESS_NOTIFY_CHANNEL", ""),
		NotifyPushoverToken:   env("WEBPROGRESS_NOTIFY_PUSHOVER_TOKEN", ""),
		NotifyPushoverUser:    env("WEBPROGRESS_NOTIFY_PUSHOVER_USER", ""),
		NotifySlackWebhookURL: env("WEBPROGRESS_NOTIFY_SLACK_WEBHOOK_URL", ""),
		NotifyWebhookURL:      env("WEBPROGRESS_NOTIFY_WEBHOOK_URL", ""),
		NotifyWebhookHeader:   env("WEBPROGRESS_NOTIFY_WEBHOOK_HEADER", ""),
		NotifyStallSeconds:    envInt("WEBPROGRESS_NOTIFY_STALL_SECONDS", 0),
	}
}

// DefaultNotify is the server-wide fallback notification config, assembled from
// the WEBPROGRESS_NOTIFY_* env vars. A user's persisted settings override it.
func (s *Settings) DefaultNotify() notify.Config {
	headerName, headerValue := notify.ParseHeader(s.NotifyWebhookHeader)
	return notify.Config{
		Channel:            notify.Channel(s.NotifyChannel),
		PushoverToken:      s.NotifyPushoverToken,
		PushoverUser:       s.NotifyPushoverUser,
		SlackWebhookURL:    s.NotifySlackWebhookURL,
		WebhookURL:         s.NotifyWebhookURL,
		WebhookHeaderName:  headerName,
		WebhookHeaderValue: headerValue,
		StallSeconds:       s.NotifyStallSeconds,
	}
}

// RedirectURI is the OIDC callback, derived from BaseURL + "/auth". It must be
// registered as a redirect URI in the provider.
func (s *Settings) RedirectURI() string {
	return strings.TrimRight(s.BaseURL, "/") + "/auth"
}

// Scopes splits OIDCScope into the individual scope values.
func (s *Settings) Scopes() []string {
	return strings.Fields(s.OIDCScope)
}

// RequireOIDC fails fast if any required OIDC setting is empty.
func (s *Settings) RequireOIDC() error {
	var missing []string
	if s.OIDCClientID == "" {
		missing = append(missing, "WEBPROGRESS_OIDC_CLIENT_ID")
	}
	if s.OIDCClientSecret == "" {
		missing = append(missing, "WEBPROGRESS_OIDC_CLIENT_SECRET")
	}
	if s.OIDCServerMetadataURL == "" {
		missing = append(missing, "WEBPROGRESS_OIDC_SERVER_METADATA_URL")
	}
	if len(missing) > 0 {
		return fmt.Errorf("Missing OIDC configuration: %s", strings.Join(missing, ", "))
	}
	return nil
}

// LogConfig logs the effective settings, masking sensitive values.
func (s *Settings) LogConfig() {
	// One structured event (not one line per setting) so a log collector keeps
	// the startup configuration together.
	slog.Info("webprogress settings",
		"oidc_client_id", s.OIDCClientID,
		"oidc_client_secret", mask(s.OIDCClientSecret),
		"oidc_server_metadata_url", s.OIDCServerMetadataURL,
		"oidc_scope", s.OIDCScope,
		"base_url", s.BaseURL,
		"session_secret", mask(s.SessionSecret),
		"db_path", s.DBPath,
		"default_update_interval_seconds", s.DefaultUpdateIntervalSeconds,
		"redirect_uri", s.RedirectURI(),
		"notify_channel", s.NotifyChannel,
		"notify_pushover_token", mask(s.NotifyPushoverToken),
		"notify_pushover_user", mask(s.NotifyPushoverUser),
		"notify_slack_webhook_url", mask(s.NotifySlackWebhookURL),
		"notify_webhook_url", mask(s.NotifyWebhookURL),
		"notify_webhook_header", mask(s.NotifyWebhookHeader),
		"notify_stall_seconds", s.NotifyStallSeconds,
	)
}

func mask(v string) string {
	if v == "" {
		return ""
	}
	return "***"
}

func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v, ok := os.LookupEnv(key); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n
		}
	}
	return def
}

func envFloat(key string, def float64) float64 {
	if v, ok := os.LookupEnv(key); ok {
		if n, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
			return n
		}
	}
	return def
}
