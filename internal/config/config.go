package config

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	// MinRetentionDays is the minimum allowed hot log retention period in days.
	MinRetentionDays = 7
	// MaxRetentionDays is the maximum allowed hot log retention period in days.
	MaxRetentionDays = 30
)

// Config holds the complete runtime configuration for SyslogGuard.
type Config struct {
	Server  ServerConfig  `yaml:"server" json:"server"`
	Ingest  IngestConfig  `yaml:"ingest" json:"ingest"`
	Storage StorageConfig `yaml:"storage" json:"storage"`
	Alert   AlertConfig   `yaml:"alert" json:"alert"`
	Secrets SecretsConfig `yaml:"-" json:"-"`
}

// ServerConfig configures the local HTTP management console.
type ServerConfig struct {
	ListenAddr         string `yaml:"listen_addr" json:"listen_addr"`
	ReadTimeoutSec     int    `yaml:"read_timeout_sec" json:"read_timeout_sec"`
	WriteTimeoutSec    int    `yaml:"write_timeout_sec" json:"write_timeout_sec"`
	OpenBrowserOnStart bool   `yaml:"open_browser_on_start" json:"open_browser_on_start"`
}

// IngestConfig configures syslog listeners and the ingestion pipeline.
type IngestConfig struct {
	UDPAddr           string `yaml:"udp_addr" json:"udp_addr"`
	TCPAddr           string `yaml:"tcp_addr" json:"tcp_addr"`
	EnableUDP         bool   `yaml:"enable_udp" json:"enable_udp"`
	EnableTCP         bool   `yaml:"enable_tcp" json:"enable_tcp"`
	EnableTLS         bool   `yaml:"enable_tls" json:"enable_tls"`
	TLSAddr           string `yaml:"tls_addr" json:"tls_addr"`
	TLSCertFile       string `yaml:"tls_cert_file" json:"tls_cert_file"`
	TLSKeyFile        string `yaml:"tls_key_file" json:"tls_key_file"`
	MaxPacketBytes    int    `yaml:"max_packet_bytes" json:"max_packet_bytes"`
	TCPIdleTimeoutSec int    `yaml:"tcp_idle_timeout_sec" json:"tcp_idle_timeout_sec"`
	QueueCapacity     int    `yaml:"queue_capacity" json:"queue_capacity"`
	Workers           int    `yaml:"workers" json:"workers"`
	BatchSize         int    `yaml:"batch_size" json:"batch_size"`
	BatchFlushMS      int    `yaml:"batch_flush_ms" json:"batch_flush_ms"`
}

// StorageConfig configures SQLite hot storage and cold archive ILM.
type StorageConfig struct {
	DBPath             string `yaml:"db_path" json:"db_path"`
	ArchiveDir         string `yaml:"archive_dir" json:"archive_dir"`
	RetentionDays      int    `yaml:"retention_days" json:"retention_days"`
	MaxArchiveMB       int    `yaml:"max_archive_mb" json:"max_archive_mb"`
	ILMIntervalMinutes int    `yaml:"ilm_interval_minutes" json:"ilm_interval_minutes"`
}

// AlertConfig configures non-secret alerting parameters.
type AlertConfig struct {
	SMTPHost               string   `yaml:"smtp_host" json:"smtp_host"`
	SMTPPort               int      `yaml:"smtp_port" json:"smtp_port"`
	SMTPUser               string   `yaml:"smtp_user" json:"smtp_user"`
	SMTPFrom               string   `yaml:"smtp_from" json:"smtp_from"`
	SMTPTo                 []string `yaml:"smtp_to" json:"smtp_to"`
	SMTPTimeoutSec         int      `yaml:"smtp_timeout_sec" json:"smtp_timeout_sec"`
	WebhookTimeoutSec      int      `yaml:"webhook_timeout_sec" json:"webhook_timeout_sec"`
	DefaultWebhookTemplate string   `yaml:"default_webhook_template" json:"default_webhook_template"`
	HeartbeatCheckSec      int      `yaml:"heartbeat_check_sec" json:"heartbeat_check_sec"`
}

// SecretsConfig holds sensitive credentials loaded exclusively from environment variables.
// It is deliberately excluded from YAML and JSON marshaling/unmarshaling.
type SecretsConfig struct {
	SMTPPassword      string `yaml:"-" json:"-"`
	WebhookURL        string `yaml:"-" json:"-"`
	WebhookToken      string `yaml:"-" json:"-"`
	AdminPasswordHash string `yaml:"-" json:"-"`
	SessionSecret     string `yaml:"-" json:"-"`
}

// DefaultConfig returns a Config initialized with safe production defaults.
func DefaultConfig() *Config {
	return &Config{
		Server: ServerConfig{
			ListenAddr:         "127.0.0.1:8080",
			ReadTimeoutSec:     15,
			WriteTimeoutSec:    30,
			OpenBrowserOnStart: true,
		},
		Ingest: IngestConfig{
			UDPAddr:           ":514",
			TCPAddr:           ":514",
			EnableUDP:         true,
			EnableTCP:         true,
			EnableTLS:         false,
			TLSAddr:           ":6514",
			MaxPacketBytes:    65536,
			TCPIdleTimeoutSec: 60,
			QueueCapacity:     16384,
			Workers:           4,
			BatchSize:         500,
			BatchFlushMS:      500,
		},
		Storage: StorageConfig{
			DBPath:             "./data/syslog-guard.db",
			ArchiveDir:         "./data/archives",
			RetentionDays:      14,
			MaxArchiveMB:       2048,
			ILMIntervalMinutes: 60,
		},
		Alert: AlertConfig{
			SMTPPort:               587,
			SMTPTimeoutSec:         10,
			WebhookTimeoutSec:      10,
			DefaultWebhookTemplate: "generic",
			HeartbeatCheckSec:      60,
		},
	}
}

// Load reads an optional .env file, an optional YAML config file, and environment secrets.
// Missing .env or YAML files are ignored and fall back to safe defaults.
func Load(configPath, envPath string) (*Config, error) {
	if envPath != "" {
		if err := LoadDotEnv(envPath); err != nil {
			return nil, fmt.Errorf("load dotenv %q: %w", envPath, err)
		}
	}

	cfg := DefaultConfig()

	if configPath != "" {
		data, err := os.ReadFile(configPath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("read config %q: %w", configPath, err)
			}
		} else if len(strings.TrimSpace(string(data))) > 0 {
			if err := yaml.Unmarshal(data, cfg); err != nil {
				return nil, fmt.Errorf("parse yaml config %q: %w", configPath, err)
			}
		}
	}

	// Secrets are loaded exclusively from environment variables.
	cfg.Secrets = SecretsConfig{
		SMTPPassword:      os.Getenv("SYSLOG_SMTP_PASSWORD"),
		WebhookURL:        os.Getenv("SYSLOG_WEBHOOK_URL"),
		WebhookToken:      os.Getenv("SYSLOG_WEBHOOK_TOKEN"),
		AdminPasswordHash: os.Getenv("SYSLOG_ADMIN_PASSWORD_HASH"),
		SessionSecret:     os.Getenv("SYSLOG_SESSION_SECRET"),
	}

	if strings.TrimSpace(cfg.Secrets.SessionSecret) == "" {
		secret, err := generateRandomHex(32)
		if err != nil {
			return nil, fmt.Errorf("generate session secret: %w", err)
		}
		cfg.Secrets.SessionSecret = secret
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return cfg, nil
}

// LoadDotEnv parses a simple KEY=VALUE .env file supporting comments and quoted values.
// It never overwrites environment variables that are already set in the process environment.
func LoadDotEnv(path string) error {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		// Strip UTF-8 BOM on the first line if present.
		if lineNum == 1 {
			line = strings.TrimPrefix(line, "\uFEFF")
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		}

		eqIdx := strings.IndexByte(line, '=')
		if eqIdx <= 0 {
			continue
		}

		key := strings.TrimSpace(line[:eqIdx])
		rawVal := strings.TrimSpace(line[eqIdx+1:])
		if key == "" {
			continue
		}

		val := parseDotEnvValue(rawVal)

		if _, exists := os.LookupEnv(key); !exists {
			if err := os.Setenv(key, val); err != nil {
				return fmt.Errorf("line %d: setenv %q: %w", lineNum, key, err)
			}
		}
	}
	return scanner.Err()
}

func parseDotEnvValue(raw string) string {
	if len(raw) >= 2 {
		if raw[0] == '"' && raw[len(raw)-1] == '"' {
			inner := raw[1 : len(raw)-1]
			r := strings.NewReplacer(
				`\"`, `"`,
				`\\`, `\`,
				`\n`, "\n",
				`\r`, "\r",
				`\t`, "\t",
			)
			return r.Replace(inner)
		}
		if raw[0] == '\'' && raw[len(raw)-1] == '\'' {
			return raw[1 : len(raw)-1]
		}
	}

	// For unquoted values, strip inline comments preceded by whitespace.
	for i := 0; i < len(raw); i++ {
		if raw[i] == '#' && i > 0 && (raw[i-1] == ' ' || raw[i-1] == '\t') {
			return strings.TrimSpace(raw[:i])
		}
	}
	return raw
}

// Validate normalizes bounded settings (such as RetentionDays clamped to 7-30) and checks required invariants.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("config is nil")
	}

	if strings.TrimSpace(c.Server.ListenAddr) == "" {
		return errors.New("server.listen_addr must not be empty")
	}
	if c.Server.ReadTimeoutSec <= 0 {
		return errors.New("server.read_timeout_sec must be positive")
	}
	if c.Server.WriteTimeoutSec <= 0 {
		return errors.New("server.write_timeout_sec must be positive")
	}

	if c.Ingest.EnableUDP && strings.TrimSpace(c.Ingest.UDPAddr) == "" {
		return errors.New("ingest.udp_addr must not be empty when enable_udp is true")
	}
	if c.Ingest.EnableTCP && strings.TrimSpace(c.Ingest.TCPAddr) == "" {
		return errors.New("ingest.tcp_addr must not be empty when enable_tcp is true")
	}
	if c.Ingest.EnableTLS {
		if strings.TrimSpace(c.Ingest.TLSAddr) == "" {
			return errors.New("ingest.tls_addr must not be empty when enable_tls is true")
		}
		if strings.TrimSpace(c.Ingest.TLSCertFile) == "" || strings.TrimSpace(c.Ingest.TLSKeyFile) == "" {
			return errors.New("ingest.tls_cert_file and ingest.tls_key_file are required when enable_tls is true")
		}
	}
	if c.Ingest.MaxPacketBytes <= 0 {
		return errors.New("ingest.max_packet_bytes must be positive")
	}
	if c.Ingest.TCPIdleTimeoutSec <= 0 {
		return errors.New("ingest.tcp_idle_timeout_sec must be positive")
	}
	if c.Ingest.QueueCapacity <= 0 {
		return errors.New("ingest.queue_capacity must be positive")
	}
	if c.Ingest.Workers <= 0 {
		return errors.New("ingest.workers must be positive")
	}
	if c.Ingest.BatchSize <= 0 {
		return errors.New("ingest.batch_size must be positive")
	}
	if c.Ingest.BatchFlushMS <= 0 {
		return errors.New("ingest.batch_flush_ms must be positive")
	}

	if strings.TrimSpace(c.Storage.DBPath) == "" {
		return errors.New("storage.db_path must not be empty")
	}
	if strings.TrimSpace(c.Storage.ArchiveDir) == "" {
		return errors.New("storage.archive_dir must not be empty")
	}
	if c.Storage.RetentionDays < MinRetentionDays {
		c.Storage.RetentionDays = MinRetentionDays
	} else if c.Storage.RetentionDays > MaxRetentionDays {
		c.Storage.RetentionDays = MaxRetentionDays
	}
	if c.Storage.MaxArchiveMB <= 0 {
		return errors.New("storage.max_archive_mb must be positive")
	}
	if c.Storage.ILMIntervalMinutes <= 0 {
		return errors.New("storage.ilm_interval_minutes must be positive")
	}

	if c.Alert.SMTPPort < 1 || c.Alert.SMTPPort > 65535 {
		return errors.New("alert.smtp_port must be between 1 and 65535")
	}
	if c.Alert.SMTPTimeoutSec <= 0 {
		return errors.New("alert.smtp_timeout_sec must be positive")
	}
	if c.Alert.WebhookTimeoutSec <= 0 {
		return errors.New("alert.webhook_timeout_sec must be positive")
	}
	if strings.TrimSpace(c.Alert.DefaultWebhookTemplate) == "" {
		c.Alert.DefaultWebhookTemplate = "generic"
	}
	if c.Alert.HeartbeatCheckSec <= 0 {
		return errors.New("alert.heartbeat_check_sec must be positive")
	}

	return nil
}

// IsLoopbackListen reports whether server.listen_addr binds strictly to a loopback interface.
func (c *Config) IsLoopbackListen() bool {
	if c == nil {
		return false
	}
	addr := strings.TrimSpace(c.Server.ListenAddr)
	if addr == "" {
		return false
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		// Handle bare host/IP without port.
		host = addr
	}
	host = strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(host), "]"), "[")
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	// Strip IPv6 zone ID if present (e.g., "::1%lo0").
	if zoneIdx := strings.IndexByte(host, '%'); zoneIdx != -1 {
		host = host[:zoneIdx]
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// AuthEnabled reports whether administrator password authentication is configured.
func (c *Config) AuthEnabled() bool {
	if c == nil {
		return false
	}
	return strings.TrimSpace(c.Secrets.AdminPasswordHash) != ""
}

// InsecureLANWarning reports whether the web UI is exposed beyond loopback without authentication.
func (c *Config) InsecureLANWarning() bool {
	return !c.IsLoopbackListen() && !c.AuthEnabled()
}

func generateRandomHex(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
