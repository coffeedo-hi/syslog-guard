package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"syslog-guard/internal/config"
	"syslog-guard/internal/model"
)

const (
	webhookTemplateGeneric = "generic"
	webhookTemplateTeams   = "teams"
	webhookTemplateSlack   = "slack"
	webhookTemplateDiscord = "discord"
	webhookTemplateLINE    = "line"
)

// WebhookPayload holds structured alert fields formatted for each webhook template.
type WebhookPayload struct {
	Title           string `json:"title"`
	Message         string `json:"message"`
	RiskLevel       string `json:"risk_level"`
	RuleName        string `json:"rule_name"`
	SuppressedCount int    `json:"suppressed_count"`
	TriggeredAt     string `json:"triggered_at"`
}

func normalizeWebhookTemplate(template string) string {
	switch strings.ToLower(strings.TrimSpace(template)) {
	case webhookTemplateTeams:
		return webhookTemplateTeams
	case webhookTemplateSlack:
		return webhookTemplateSlack
	case webhookTemplateDiscord:
		return webhookTemplateDiscord
	case webhookTemplateLINE:
		return webhookTemplateLINE
	case "", webhookTemplateGeneric:
		return webhookTemplateGeneric
	default:
		return webhookTemplateGeneric
	}
}

func riskThemeColorHex(risk string) string {
	switch risk {
	case model.RiskDanger:
		return "D13438"
	case model.RiskWarning:
		return "F7630C"
	case model.RiskNotice:
		return "FFB900"
	default:
		return "107C10"
	}
}

func riskColorInt(risk string) int {
	switch risk {
	case model.RiskDanger:
		return 0xD13438
	case model.RiskWarning:
		return 0xF7630C
	case model.RiskNotice:
		return 0xFFB900
	default:
		return 0x107C10
	}
}

func formatWebhookPayload(template string, p WebhookPayload) ([]byte, error) {
	tpl := normalizeWebhookTemplate(template)
	if p.TriggeredAt == "" {
		p.TriggeredAt = model.FormatUTC(time.Now().UTC())
	}

	switch tpl {
	case webhookTemplateGeneric:
		return json.Marshal(p)

	case webhookTemplateTeams:
		facts := []map[string]string{
			{"name": "風險等級", "value": p.RiskLevel},
			{"name": "告警規則", "value": p.RuleName},
			{"name": "觸發時間 (UTC)", "value": p.TriggeredAt},
		}
		if p.SuppressedCount > 0 {
			facts = append(facts, map[string]string{
				"name":  "合併抑制筆數",
				"value": fmt.Sprintf("%d", p.SuppressedCount),
			})
		}
		card := map[string]any{
			"@type":      "MessageCard",
			"@context":   "https://schema.org/extensions",
			"themeColor": riskThemeColorHex(p.RiskLevel),
			"summary":    p.Title,
			"title":      p.Title,
			"sections": []map[string]any{
				{
					"activityTitle":    fmt.Sprintf("【%s】%s", p.RiskLevel, p.RuleName),
					"activitySubtitle": p.TriggeredAt,
					"facts":            facts,
					"text":             p.Message,
					"markdown":         true,
				},
			},
		}
		return json.Marshal(card)

	case webhookTemplateSlack:
		fallback := fmt.Sprintf("[%s] %s - %s", p.RiskLevel, p.Title, p.Message)
		fields := []map[string]string{
			{"type": "mrkdwn", "text": fmt.Sprintf("*風險等級：*\n%s", p.RiskLevel)},
			{"type": "mrkdwn", "text": fmt.Sprintf("*規則名稱：*\n%s", p.RuleName)},
			{"type": "mrkdwn", "text": fmt.Sprintf("*觸發時間 (UTC)：*\n%s", p.TriggeredAt)},
		}
		if p.SuppressedCount > 0 {
			fields = append(fields, map[string]string{
				"type": "mrkdwn",
				"text": fmt.Sprintf("*合併抑制：*\n%d 筆", p.SuppressedCount),
			})
		}
		payload := map[string]any{
			"text": fallback,
			"blocks": []map[string]any{
				{
					"type": "header",
					"text": map[string]string{
						"type": "plain_text",
						"text": truncateRunes(p.Title, 140),
					},
				},
				{
					"type":   "section",
					"fields": fields,
				},
				{
					"type": "section",
					"text": map[string]string{
						"type": "mrkdwn",
						"text": p.Message,
					},
				},
			},
		}
		return json.Marshal(payload)

	case webhookTemplateDiscord:
		fields := []map[string]any{
			{"name": "風險等級", "value": nonEmptyOrDash(p.RiskLevel), "inline": true},
			{"name": "告警規則", "value": nonEmptyOrDash(p.RuleName), "inline": true},
		}
		if p.SuppressedCount > 0 {
			fields = append(fields, map[string]any{
				"name":   "合併抑制筆數",
				"value":  fmt.Sprintf("%d", p.SuppressedCount),
				"inline": true,
			})
		}
		payload := map[string]any{
			"content": fmt.Sprintf("[%s] %s", p.RiskLevel, p.Title),
			"embeds": []map[string]any{
				{
					"title":       truncateRunes(p.Title, 250),
					"description": truncateRunes(p.Message, 4000),
					"color":       riskColorInt(p.RiskLevel),
					"fields":      fields,
					"timestamp":   p.TriggeredAt,
				},
			},
		}
		return json.Marshal(payload)

	case webhookTemplateLINE:
		var b strings.Builder
		fmt.Fprintf(&b, "【%s】%s\n", p.RiskLevel, p.Title)
		if p.RuleName != "" {
			fmt.Fprintf(&b, "規則：%s\n", p.RuleName)
		}
		fmt.Fprintf(&b, "內容：%s\n", p.Message)
		if p.SuppressedCount > 0 {
			fmt.Fprintf(&b, "冷卻期間合併抑制：%d 筆\n", p.SuppressedCount)
		}
		fmt.Fprintf(&b, "時間 (UTC)：%s", p.TriggeredAt)

		payload := map[string]any{
			"messages": []map[string]string{
				{
					"type": "text",
					"text": truncateRunes(b.String(), 4900),
				},
			},
		}
		return json.Marshal(payload)

	default:
		return json.Marshal(p)
	}
}

func sendWebhook(ctx context.Context, cfg config.AlertConfig, secrets config.SecretsConfig, template string, p WebhookPayload) error {
	rawURL := strings.TrimSpace(secrets.WebhookURL)
	if rawURL == "" {
		return errors.New("Webhook URL 尚未設定，請透過環境變數 SYSLOG_WEBHOOK_URL 提供")
	}

	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return errors.New("SYSLOG_WEBHOOK_URL 格式無效，僅支援有效的 http:// 或 https:// 網址")
	}

	body, err := formatWebhookPayload(template, p)
	if err != nil {
		return fmt.Errorf("序列化 Webhook 內容失敗：%w", err)
	}

	timeoutSec := cfg.WebhookTimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 10
	}
	timeout := time.Duration(timeoutSec) * time.Second

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("建立 Webhook 請求失敗：%w", err)
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")

	token := strings.TrimSpace(secrets.WebhookToken)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("發送 Webhook 失敗：%w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		detail := strings.TrimSpace(string(snippet))
		if detail != "" {
			return fmt.Errorf("Webhook 回應異常 HTTP %d：%s", resp.StatusCode, detail)
		}
		return fmt.Errorf("Webhook 回應異常 HTTP %d", resp.StatusCode)
	}

	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return nil
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxRunes])
}

func nonEmptyOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
