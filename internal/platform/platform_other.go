//go:build !windows

package platform

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

const (
	// ServiceName is the Windows SCM service identifier.
	ServiceName = "SyslogGuard"
	// ServiceDisplayName is the display name in services.msc.
	ServiceDisplayName = "SyslogGuard 企業日誌守衛"
	// ServiceDescription explains the service role.
	ServiceDescription = "Windows 10 輕量級企業 Syslog 收集與繁體中文分析服務"
)

var errWindowsOnly = errors.New("此功能僅支援 Windows 作業系統")

// TrayOptions configures the system tray icon and menu callbacks.
type TrayOptions struct {
	Title      string
	WebURL     string
	StatusFunc func() string
	OnExit     func()
}

func validateBrowserURL(rawURL string) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return errors.New("網址不可為空")
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return errors.New("網址包含無效字元")
	}
	lower := strings.ToLower(trimmed)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return fmt.Errorf("不允許開啟非 http/https 網址：%q", rawURL)
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("網址格式無效：%w", err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("網址格式無效：%q", rawURL)
	}
	return nil
}

// OpenBrowser validates the URL and returns an unsupported-OS error on non-Windows platforms.
func OpenBrowser(rawURL string) error {
	if err := validateBrowserURL(rawURL); err != nil {
		return err
	}
	return errWindowsOnly
}

// RunTray is unsupported on non-Windows platforms.
func RunTray(_ TrayOptions) error {
	return errWindowsOnly
}

// RequestTrayQuit is a no-op on non-Windows platforms.
func RequestTrayQuit() {}

// IsWindowsService always returns false on non-Windows platforms.
func IsWindowsService() (bool, error) {
	return false, nil
}

// RunService is unsupported on non-Windows platforms.
func RunService(_ func(stopCh <-chan struct{}) error) error {
	return errWindowsOnly
}

// InstallService is unsupported on non-Windows platforms.
func InstallService(_ string, _ []string) error {
	return errWindowsOnly
}

// UninstallService is unsupported on non-Windows platforms.
func UninstallService() error {
	return errWindowsOnly
}

// StartService is unsupported on non-Windows platforms.
func StartService() error {
	return errWindowsOnly
}

// StopService is unsupported on non-Windows platforms.
func StopService() error {
	return errWindowsOnly
}

// ServiceStatus is unsupported on non-Windows platforms.
func ServiceStatus() (string, error) {
	return "", errWindowsOnly
}
