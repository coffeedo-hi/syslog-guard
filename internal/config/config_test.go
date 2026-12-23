package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func clearSecretEnvs(t *testing.T) {
	t.Helper()
	keys := []string{
		"SYSLOG_SMTP_PASSWORD",
		"SYSLOG_WEBHOOK_URL",
		"SYSLOG_WEBHOOK_TOKEN",
		"SYSLOG_ADMIN_PASSWORD_HASH",
		"SYSLOG_SESSION_SECRET",
	}
	for _, k := range keys {
		t.Setenv(k, "")
		if err := os.Unsetenv(k); err != nil {
			t.Fatalf("unsetenv %s: %v", k, err)
		}
	}
}

func TestDefaultsAndMissingFiles(t *testing.T) {
	clearSecretEnvs(t)

	dir := t.TempDir()
	cfg, err := Load(filepath.Join(dir, "nonexistent.yaml"), filepath.Join(dir, "nonexistent.env"))
	if err != nil {
		t.Fatalf("Load with missing files failed: %v", err)
	}

	if cfg.Server.ListenAddr != "127.0.0.1:8080" {
		t.Errorf("ListenAddr = %q, want 127.0.0.1:8080", cfg.Server.ListenAddr)
	}
	if cfg.Server.ReadTimeoutSec != 15 || cfg.Server.WriteTimeoutSec != 30 {
		t.Errorf("Server timeouts = (%d, %d), want (15, 30)", cfg.Server.ReadTimeoutSec, cfg.Server.WriteTimeoutSec)
	}
	if !cfg.Server.OpenBrowserOnStart {
		t.Errorf("OpenBrowserOnStart = false, want true")
	}
	if cfg.Ingest.UDPAddr != ":514" || cfg.Ingest.TCPAddr != ":514" || cfg.Ingest.TLSAddr != ":6514" {
		t.Errorf("Ingest addrs mismatch: udp=%q tcp=%q tls=%q", cfg.Ingest.UDPAddr, cfg.Ingest.TCPAddr, cfg.Ingest.TLSAddr)
	}
	if !cfg.Ingest.EnableUDP || !cfg.Ingest.EnableTCP || cfg.Ingest.EnableTLS {
		t.Errorf("Ingest enables mismatch: udp=%v tcp=%v tls=%v", cfg.Ingest.EnableUDP, cfg.Ingest.EnableTCP, cfg.Ingest.EnableTLS)
	}
	if cfg.Ingest.MaxPacketBytes != 65536 || cfg.Ingest.TCPIdleTimeoutSec != 60 || cfg.Ingest.QueueCapacity != 16384 || cfg.Ingest.Workers != 4 || cfg.Ingest.BatchSize != 500 || cfg.Ingest.BatchFlushMS != 500 {
		t.Errorf("Ingest tuning defaults mismatch: %+v", cfg.Ingest)
	}
	if cfg.Storage.DBPath != "./data/syslog-guard.db" || cfg.Storage.ArchiveDir != "./data/archives" {
		t.Errorf("Storage paths mismatch: %+v", cfg.Storage)
	}
	if cfg.Storage.RetentionDays != 14 || cfg.Storage.MaxArchiveMB != 2048 || cfg.Storage.ILMIntervalMinutes != 60 {
		t.Errorf("Storage defaults mismatch: %+v", cfg.Storage)
	}
	if cfg.Alert.SMTPPort != 587 || cfg.Alert.SMTPTimeoutSec != 10 || cfg.Alert.WebhookTimeoutSec != 10 || cfg.Alert.DefaultWebhookTemplate != "generic" || cfg.Alert.HeartbeatCheckSec != 60 {
		t.Errorf("Alert defaults mismatch: %+v", cfg.Alert)
	}
	if len(cfg.Secrets.SessionSecret) != 64 {
		t.Errorf("auto-generated SessionSecret length = %d, want 64 hex chars", len(cfg.Secrets.SessionSecret))
	}
	if !cfg.IsLoopbackListen() {
		t.Errorf("default ListenAddr should be loopback")
	}
	if cfg.AuthEnabled() {
		t.Errorf("default AuthEnabled should be false")
	}
	if cfg.InsecureLANWarning() {
		t.Errorf("default InsecureLANWarning should be false on loopback")
	}
}

func TestYAMLOverrideAndSecretsIgnoredInYAML(t *testing.T) {
	clearSecretEnvs(t)

	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	content := `
server:
  listen_addr: "0.0.0.0:9090"
  open_browser_on_start: false
ingest:
  udp_addr: ":1514"
  enable_tcp: false
  workers: 8
storage:
  retention_days: 21
  max_archive_mb: 4096
alert:
  smtp_host: "smtp.example.local"
  smtp_port: 465
  smtp_to:
    - "admin@example.local"
    - "soc@example.local"
  default_webhook_template: "teams"
secrets:
  smtp_password: "must-be-ignored-from-yaml"
  webhook_url: "https://ignored.example.local"
`
	if err := os.WriteFile(yamlPath, []byte(content), 0600); err != nil {
		t.Fatalf("write yaml: %v", err)
	}

	cfg, err := Load(yamlPath, "")
	if err != nil {
		t.Fatalf("Load yaml failed: %v", err)
	}

	if cfg.Server.ListenAddr != "0.0.0.0:9090" {
		t.Errorf("ListenAddr = %q, want 0.0.0.0:9090", cfg.Server.ListenAddr)
	}
	if cfg.Server.OpenBrowserOnStart {
		t.Errorf("OpenBrowserOnStart = true, want false")
	}
	if cfg.Ingest.UDPAddr != ":1514" || cfg.Ingest.EnableTCP || cfg.Ingest.Workers != 8 {
		t.Errorf("Ingest overrides mismatch: %+v", cfg.Ingest)
	}
	// Non-overridden defaults remain intact.
	if cfg.Ingest.BatchSize != 500 || cfg.Server.ReadTimeoutSec != 15 {
		t.Errorf("Unset fields lost defaults: batch=%d readTimeout=%d", cfg.Ingest.BatchSize, cfg.Server.ReadTimeoutSec)
	}
	if cfg.Storage.RetentionDays != 21 || cfg.Storage.MaxArchiveMB != 4096 {
		t.Errorf("Storage overrides mismatch: %+v", cfg.Storage)
	}
	if cfg.Alert.SMTPHost != "smtp.example.local" || cfg.Alert.SMTPPort != 465 || len(cfg.Alert.SMTPTo) != 2 || cfg.Alert.DefaultWebhookTemplate != "teams" {
		t.Errorf("Alert overrides mismatch: %+v", cfg.Alert)
	}
	if cfg.Secrets.SMTPPassword != "" || cfg.Secrets.WebhookURL != "" {
		t.Errorf("Secrets must NOT be loaded from YAML")
	}
	if !cfg.InsecureLANWarning() {
		t.Errorf("InsecureLANWarning should be true for 0.0.0.0:9090 without auth")
	}
}

func TestLoadDotEnvNoOverwrite(t *testing.T) {
	clearSecretEnvs(t)

	const existingToken = "preexisting-os-token"
	t.Setenv("SYSLOG_WEBHOOK_TOKEN", existingToken)

	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	envContent := strings.Join([]string{
		"# Full line comment",
		"",
		`SYSLOG_SMTP_PASSWORD="p@ss\"word #keep"`,
		`SYSLOG_WEBHOOK_URL='https://hooks.example.com/abc#frag'`,
		`SYSLOG_WEBHOOK_TOKEN=from-dotenv-should-not-overwrite`,
		`export SYSLOG_ADMIN_PASSWORD_HASH=$2a$10$examplehashvalue # inline comment`,
		`SYSLOG_SESSION_SECRET=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef`,
	}, "\n")
	if err := os.WriteFile(envPath, []byte(envContent), 0600); err != nil {
		t.Fatalf("write .env: %v", err)
	}

	// Ensure cleanup of env vars created by LoadDotEnv.
	for _, k := range []string{"SYSLOG_SMTP_PASSWORD", "SYSLOG_WEBHOOK_URL", "SYSLOG_ADMIN_PASSWORD_HASH", "SYSLOG_SESSION_SECRET"} {
		t.Cleanup(func() { _ = os.Unsetenv(k) })
	}

	cfg, err := Load("", envPath)
	if err != nil {
		t.Fatalf("Load dotenv failed: %v", err)
	}

	if cfg.Secrets.SMTPPassword != `p@ss"word #keep` {
		t.Errorf("SMTPPassword = %q, want %q", cfg.Secrets.SMTPPassword, `p@ss"word #keep`)
	}
	if cfg.Secrets.WebhookURL != "https://hooks.example.com/abc#frag" {
		t.Errorf("WebhookURL = %q", cfg.Secrets.WebhookURL)
	}
	if cfg.Secrets.WebhookToken != existingToken {
		t.Errorf("WebhookToken = %q, want existing %q", cfg.Secrets.WebhookToken, existingToken)
	}
	if cfg.Secrets.AdminPasswordHash != "$2a$10$examplehashvalue" {
		t.Errorf("AdminPasswordHash = %q", cfg.Secrets.AdminPasswordHash)
	}
	if cfg.Secrets.SessionSecret != "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" {
		t.Errorf("SessionSecret = %q", cfg.Secrets.SessionSecret)
	}
	if !cfg.AuthEnabled() {
		t.Errorf("AuthEnabled should be true when AdminPasswordHash is set")
	}
}

func TestRetentionClamping(t *testing.T) {
	tests := []struct {
		name string
		in   int
		want int
	}{
		{"below min negative", -5, 7},
		{"below min zero", 0, 7},
		{"below min 3", 3, 7},
		{"at min", 7, 7},
		{"in range", 14, 14},
		{"at max", 30, 30},
		{"above max 45", 45, 30},
		{"above max 365", 365, 30},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Storage.RetentionDays = tc.in
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate failed: %v", err)
			}
			if cfg.Storage.RetentionDays != tc.want {
				t.Errorf("RetentionDays = %d, want %d", cfg.Storage.RetentionDays, tc.want)
			}
		})
	}
}

func TestIsLoopbackListen(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:8080", true},
		{"127.0.0.2:8080", true},
		{"localhost:8080", true},
		{"LOCALHOST:9000", true},
		{"[::1]:8080", true},
		{"::1", true},
		{"0.0.0.0:8080", false},
		{":8080", false},
		{"192.168.1.10:8080", false},
		{"[::]:8080", false},
		{"", false},
	}

	for _, tc := range tests {
		t.Run(tc.addr, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Server.ListenAddr = tc.addr
			if got := cfg.IsLoopbackListen(); got != tc.want {
				t.Errorf("IsLoopbackListen(%q) = %v, want %v", tc.addr, got, tc.want)
			}
		})
	}
}

func TestSecretsExcludedFromMarshaling(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Secrets = SecretsConfig{
		SMTPPassword:      "SUPER_SECRET_SMTP_PASS",
		WebhookURL:        "https://secret.webhook.example/token",
		WebhookToken:      "SUPER_SECRET_WEBHOOK_TOKEN",
		AdminPasswordHash: "SUPER_SECRET_ADMIN_HASH",
		SessionSecret:     "SUPER_SECRET_SESSION_KEY",
	}

	jsonBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	yamlBytes, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("yaml.Marshal failed: %v", err)
	}

	secrets := []string{
		cfg.Secrets.SMTPPassword,
		cfg.Secrets.WebhookURL,
		cfg.Secrets.WebhookToken,
		cfg.Secrets.AdminPasswordHash,
		cfg.Secrets.SessionSecret,
	}

	for _, s := range secrets {
		if strings.Contains(string(jsonBytes), s) {
			t.Errorf("JSON output leaked secret %q", s)
		}
		if strings.Contains(string(yamlBytes), s) {
			t.Errorf("YAML output leaked secret %q", s)
		}
	}
}

func TestValidateTLSRequiresCertAndKey(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Ingest.EnableTLS = true
	if err := cfg.Validate(); err == nil {
		t.Fatalf("expected error when enable_tls=true without cert/key")
	}
	cfg.Ingest.TLSCertFile = "server.crt"
	cfg.Ingest.TLSKeyFile = "server.key"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected error with cert and key set: %v", err)
	}
}
