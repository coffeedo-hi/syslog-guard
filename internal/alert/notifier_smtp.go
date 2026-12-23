package alert

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"syslog-guard/internal/config"
)

func sendSMTP(ctx context.Context, cfg config.AlertConfig, secrets config.SecretsConfig, subject, body string) error {
	host := strings.TrimSpace(cfg.SMTPHost)
	if host == "" {
		return errors.New("SMTP 主機尚未設定，請先於設定檔填入 smtp_host")
	}

	var recipients []string
	for _, r := range cfg.SMTPTo {
		addr := sanitizeHeaderValue(strings.TrimSpace(r))
		if addr != "" {
			recipients = append(recipients, addr)
		}
	}
	if len(recipients) == 0 {
		return errors.New("SMTP 收件者尚未設定，請先於設定檔填入 smtp_to")
	}

	if secrets.SMTPPassword == "" {
		return errors.New("SMTP 密碼尚未設定，請透過環境變數 SYSLOG_SMTP_PASSWORD 提供")
	}

	from := sanitizeHeaderValue(strings.TrimSpace(cfg.SMTPFrom))
	if from == "" {
		from = sanitizeHeaderValue(strings.TrimSpace(cfg.SMTPUser))
	}
	if from == "" {
		return errors.New("SMTP 寄件者尚未設定，請於設定檔填入 smtp_from 或 smtp_user")
	}

	port := cfg.SMTPPort
	if port <= 0 {
		port = 587
	}
	timeoutSec := cfg.SMTPTimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 10
	}
	timeout := time.Duration(timeoutSec) * time.Second

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	var (
		conn net.Conn
		err  error
	)
	if port == 465 {
		tlsDialer := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: timeout},
			Config:    &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
		}
		conn, err = tlsDialer.DialContext(dialCtx, "tcp", addr)
	} else {
		netDialer := &net.Dialer{Timeout: timeout}
		conn, err = netDialer.DialContext(dialCtx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("連線至 SMTP 伺服器 %s 失敗：%w", addr, err)
	}
	defer func() { _ = conn.Close() }()

	if deadline, ok := dialCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return fmt.Errorf("建立 SMTP 用戶端失敗：%w", err)
	}
	defer func() { _ = client.Close() }()

	if port != 465 {
		if ok, _ := client.Extension("STARTTLS"); ok {
			tlsCfg := &tls.Config{
				ServerName: host,
				MinVersion: tls.VersionTLS12,
			}
			if err := client.StartTLS(tlsCfg); err != nil {
				return fmt.Errorf("SMTP STARTTLS 交握失敗：%w", err)
			}
		}
	}

	user := strings.TrimSpace(cfg.SMTPUser)
	if user != "" && secrets.SMTPPassword != "" {
		auth := smtp.PlainAuth("", user, secrets.SMTPPassword, host)
		if err := client.Auth(auth); err != nil {
			// Never include password material in error messages.
			return fmt.Errorf("SMTP 身分驗證失敗：%w", err)
		}
	}

	if err := client.Mail(from); err != nil {
		return fmt.Errorf("設定 SMTP 寄件者失敗：%w", err)
	}
	for _, rcpt := range recipients {
		if err := client.Rcpt(rcpt); err != nil {
			return fmt.Errorf("設定 SMTP 收件者 %s 失敗：%w", rcpt, err)
		}
	}

	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("開始寫入 SMTP 郵件內容失敗：%w", err)
	}

	msg := buildMIMEMessage(from, recipients, subject, body)
	if _, err := wc.Write([]byte(msg)); err != nil {
		_ = wc.Close()
		return fmt.Errorf("傳送 SMTP 郵件內容失敗：%w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("結束 SMTP 郵件傳送失敗：%w", err)
	}

	_ = client.Quit()
	return nil
}

func buildMIMEMessage(from string, to []string, subject, body string) string {
	cleanSubject := sanitizeHeaderValue(subject)
	encodedSubject := mime.QEncoding.Encode("UTF-8", cleanSubject)
	normalizedBody := strings.ReplaceAll(body, "\r\n", "\n")
	normalizedBody = strings.ReplaceAll(normalizedBody, "\r", "\n")
	normalizedBody = strings.ReplaceAll(normalizedBody, "\n", "\r\n")

	var b strings.Builder
	b.WriteString("From: ")
	b.WriteString(from)
	b.WriteString("\r\n")
	b.WriteString("To: ")
	b.WriteString(strings.Join(to, ", "))
	b.WriteString("\r\n")
	b.WriteString("Subject: ")
	b.WriteString(encodedSubject)
	b.WriteString("\r\n")
	b.WriteString("Date: ")
	b.WriteString(time.Now().UTC().Format(time.RFC1123Z))
	b.WriteString("\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	b.WriteString("Content-Transfer-Encoding: 8bit\r\n")
	b.WriteString("\r\n")
	b.WriteString(normalizedBody)
	if !strings.HasSuffix(normalizedBody, "\r\n") {
		b.WriteString("\r\n")
	}
	return b.String()
}

func sanitizeHeaderValue(s string) string {
	r := strings.NewReplacer("\r", " ", "\n", " ")
	return strings.TrimSpace(r.Replace(s))
}
