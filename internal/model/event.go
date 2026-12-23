package model

import (
	"encoding/json"
	"time"
)

// Risk level constants (Traditional Chinese).
const (
	RiskNormal  = "正常"
	RiskNotice  = "提醒"
	RiskWarning = "警告"
	RiskDanger  = "危險"
)

// Category constants (Traditional Chinese).
const (
	CatLogin         = "登入紀錄"
	CatSecurityBlock = "安全攔截"
	CatAccountChange = "帳號異動"
	CatDeviceStatus  = "設備狀態"
	CatNetwork       = "網路連線"
	CatOther         = "其他"
)

// Vendor constants.
const (
	VendorFortinet      = "fortinet"
	VendorMicrosoft     = "microsoft"
	VendorZyXEL         = "zyxel"
	VendorDLink         = "dlink"
	VendorAruba         = "aruba"
	VendorHPE           = "hpe"
	VendorTPLink        = "tplink"
	VendorGenericSwitch = "generic_switch"
	VendorUnknown       = "unknown"
)

// Product constants.
const (
	ProductFortiGate     = "fortigate"
	ProductWindowsServer = "windows_server"
	ProductSwitch        = "switch"
	ProductUnknown       = "unknown"
)

// UTCTimeFormat is the canonical millisecond-precision UTC timestamp format used across storage and APIs.
const UTCTimeFormat = "2006-01-02T15:04:05.000Z"

// FormatUTC formats a time.Time in canonical UTC format.
func FormatUTC(t time.Time) string {
	return t.UTC().Format(UTCTimeFormat)
}

// ParseUTC parses a canonical UTC timestamp string.
func ParseUTC(s string) (time.Time, error) {
	t, err := time.Parse(UTCTimeFormat, s)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

// RawPacket represents a raw syslog packet received from UDP, TCP, or TLS transport.
type RawPacket struct {
	ReceivedAt time.Time `json:"received_at"`
	SourceIP   string    `json:"source_ip"`
	Protocol   string    `json:"protocol"`
	Payload    []byte    `json:"payload"`
}

// SyslogEvent represents a normalized syslog event stored in syslog_events.
type SyslogEvent struct {
	ID                int64          `json:"id"`
	ReceivedAt        string         `json:"received_at"`
	EventTime         string         `json:"event_time"`
	SourceIP          string         `json:"source_ip"`
	SourceHost        string         `json:"source_host"`
	DeviceDisplayName string         `json:"device_display_name,omitempty"`
	Vendor            string         `json:"vendor"`
	Product           string         `json:"product"`
	Facility          int            `json:"facility"`
	Severity          int            `json:"severity"`
	ParseError        bool           `json:"parse_error"`
	RawMessage        string         `json:"raw_message"`
	SummaryZH         string         `json:"summary_zh"`
	RiskLevelZH       string         `json:"risk_level_zh"`
	CategoryZH        string         `json:"category_zh"`
	LogType           string         `json:"log_type"`
	LogSubtype        string         `json:"log_subtype"`
	Action            string         `json:"action"`
	PolicyID          string         `json:"policy_id"`
	EventID           string         `json:"event_id"`
	SrcIP             string         `json:"src_ip"`
	SrcPort           int            `json:"src_port"`
	DstIP             string         `json:"dst_ip"`
	DstPort           int            `json:"dst_port"`
	UserName          string         `json:"user_name"`
	InterfaceName     string         `json:"interface_name"`
	ExtraFields       map[string]any `json:"extra_fields,omitempty"`
}

// ExtraFieldsJSON serializes ExtraFields to a JSON object string, returning "{}" when nil or empty.
func (e *SyslogEvent) ExtraFieldsJSON() string {
	if e == nil || len(e.ExtraFields) == 0 {
		return "{}"
	}
	b, err := json.Marshal(e.ExtraFields)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// Device represents a monitored syslog-sending device.
type Device struct {
	SourceIP            string  `json:"source_ip"`
	DisplayName         string  `json:"display_name"`
	Hostname            string  `json:"hostname"`
	Vendor              string  `json:"vendor"`
	Product             string  `json:"product"`
	FirstSeen           string  `json:"first_seen"`
	LastSeen            string  `json:"last_seen"`
	TotalEvents         int64   `json:"total_events"`
	CurrentEPS          float64 `json:"current_eps"`
	HeartbeatTimeoutSec int     `json:"heartbeat_timeout_sec"`
	Status              string  `json:"status"`
	Muted               bool    `json:"muted"`
	UpdatedAt           string  `json:"updated_at"`
}

// AlertRule defines a configurable alerting rule.
type AlertRule struct {
	ID               int64  `json:"id"`
	Name             string `json:"name"`
	Enabled          bool   `json:"enabled"`
	RuleType         string `json:"rule_type"`
	MatchVendor      string `json:"match_vendor"`
	MatchCategoryZH  string `json:"match_category_zh"`
	MatchRiskLevelZH string `json:"match_risk_level_zh"`
	MatchEventID     string `json:"match_event_id"`
	MatchAction      string `json:"match_action"`
	GroupBy          string `json:"group_by"`
	ThresholdCount   int    `json:"threshold_count"`
	WindowSec        int    `json:"window_sec"`
	CooldownSec      int    `json:"cooldown_sec"`
	NotifyEmail      bool   `json:"notify_email"`
	NotifyWebhook    bool   `json:"notify_webhook"`
	WebhookTemplate  string `json:"webhook_template"`
	CreatedAt        string `json:"created_at"`
	UpdatedAt        string `json:"updated_at"`
}

// AlertHistory records a triggered alert and its delivery outcome.
type AlertHistory struct {
	ID              int64  `json:"id"`
	RuleID          *int64 `json:"rule_id,omitempty"`
	RuleName        string `json:"rule_name"`
	DedupKey        string `json:"dedup_key"`
	RiskLevelZH     string `json:"risk_level_zh"`
	TitleZH         string `json:"title_zh"`
	MessageZH       string `json:"message_zh"`
	SuppressedCount int    `json:"suppressed_count"`
	Channel         string `json:"channel"`
	DeliveryStatus  string `json:"delivery_status"`
	ErrorDetail     string `json:"error_detail"`
	TriggeredAt     string `json:"triggered_at"`
}

// ArchiveRecord tracks a compressed cold-storage archive file and its integrity status.
type ArchiveRecord struct {
	ID             int64  `json:"id"`
	ArchiveDate    string `json:"archive_date"`
	SourceIP       string `json:"source_ip"`
	RelPath        string `json:"rel_path"`
	EventCount     int64  `json:"event_count"`
	SizeBytes      int64  `json:"size_bytes"`
	SHA256Hash     string `json:"sha256_hash"`
	CreatedAt      string `json:"created_at"`
	LastVerifiedAt string `json:"last_verified_at"`
	VerifyStatus   string `json:"verify_status"`
}

// EventFilter specifies query filters for searching syslog events.
type EventFilter struct {
	CategoryZH     string `json:"category_zh"`
	RiskLevelZH    string `json:"risk_level_zh"`
	Vendor         string `json:"vendor"`
	SourceIP       string `json:"source_ip"`
	Keyword        string `json:"keyword"`
	OnlyImportant  bool   `json:"only_important"`
	ParseErrorOnly bool   `json:"parse_error_only"`
	FromUTC        string `json:"from_utc"`
	ToUTC          string `json:"to_utc"`
	Limit          int    `json:"limit"`
	Offset         int    `json:"offset"`
}

// DashboardKPI summarizes real-time system health and daily security counters.
type DashboardKPI struct {
	SystemStatus        string `json:"system_status"`
	StatusReasonZH      string `json:"status_reason_zh"`
	TodayBlockedCount   int64  `json:"today_blocked_count"`
	TodayLoginFailCount int64  `json:"today_login_fail_count"`
	TodayDangerCount    int64  `json:"today_danger_count"`
	OnlineDevices       int    `json:"online_devices"`
	OfflineDevices      int    `json:"offline_devices"`
	TotalDevices        int    `json:"total_devices"`
	DroppedEventsCount  int64  `json:"dropped_events_count"`
	QueueDepth          int    `json:"queue_depth"`
	QueueCapacity       int    `json:"queue_capacity"`
	InsecureLANWarning  bool   `json:"insecure_lan_warning"`
}
