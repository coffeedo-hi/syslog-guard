//go:build windows

package platform

import (
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	// ServiceName is the Windows SCM service identifier.
	ServiceName = "SyslogGuard"
	// ServiceDisplayName is the Traditional Chinese display name in services.msc.
	ServiceDisplayName = "SyslogGuard 企業日誌守衛"
	// ServiceDescription explains the service role in services.msc.
	ServiceDescription = "Windows 10 輕量級企業 Syslog 收集與繁體中文分析服務"
)

// IsWindowsService reports whether the current process was started by the Windows SCM.
func IsWindowsService() (bool, error) {
	return svc.IsWindowsService()
}

type serviceHandler struct {
	run func(stopCh <-chan struct{}) error
}

func (h *serviceHandler) Execute(_ []string, r <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.StartPending}

	stopCh := make(chan struct{})
	errCh := make(chan error, 1)
	go func() {
		errCh <- h.run(stopCh)
	}()

	status <- svc.Status{State: svc.Running, Accepts: accepted}

	stopping := false
	for {
		select {
		case err := <-errCh:
			if !stopping {
				status <- svc.Status{State: svc.StopPending}
			}
			status <- svc.Status{State: svc.Stopped}
			if err != nil {
				return true, 1
			}
			return false, 0
		case req := <-r:
			switch req.Cmd {
			case svc.Interrogate:
				status <- req.CurrentStatus
			case svc.Stop, svc.Shutdown:
				if !stopping {
					stopping = true
					status <- svc.Status{State: svc.StopPending}
					close(stopCh)
				}
			}
		}
	}
}

// RunService executes run inside the Windows Service Control Manager lifecycle.
func RunService(run func(stopCh <-chan struct{}) error) error {
	if run == nil {
		return errors.New("service run callback must not be nil")
	}
	return svc.Run(ServiceName, &serviceHandler{run: run})
}

// InstallService registers SyslogGuard as an automatic-start Windows service.
func InstallService(exePath string, args []string) error {
	absExe, err := filepath.Abs(exePath)
	if err != nil {
		return fmt.Errorf("解析執行檔路徑失敗：%w", err)
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("連線至 Windows 服務管理員失敗（請確認是否以系統管理員身分執行）：%w", err)
	}
	defer m.Disconnect()

	if existing, err := m.OpenService(ServiceName); err == nil {
		_ = existing.Close()
		return fmt.Errorf("服務 %q 已安裝，請先執行 service uninstall", ServiceName)
	}

	cfg := mgr.Config{
		StartType:   mgr.StartAutomatic,
		DisplayName: ServiceDisplayName,
		Description: ServiceDescription,
	}
	s, err := m.CreateService(ServiceName, absExe, cfg, args...)
	if err != nil {
		return fmt.Errorf("建立服務 %q 失敗：%w", ServiceName, err)
	}
	defer s.Close()
	return nil
}

// UninstallService stops (if running) and removes the SyslogGuard Windows service.
func UninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("連線至 Windows 服務管理員失敗（請確認是否以系統管理員身分執行）：%w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		return fmt.Errorf("找不到服務 %q：%w", ServiceName, err)
	}
	defer s.Close()

	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		_, _ = s.Control(svc.Stop)
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			cur, qErr := s.Query()
			if qErr != nil || cur.State == svc.Stopped {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
	}

	if err := s.Delete(); err != nil {
		return fmt.Errorf("移除服務 %q 失敗：%w", ServiceName, err)
	}
	return nil
}

// StartService starts the registered SyslogGuard Windows service.
func StartService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("連線至 Windows 服務管理員失敗（請確認是否以系統管理員身分執行）：%w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		return fmt.Errorf("找不到服務 %q：%w", ServiceName, err)
	}
	defer s.Close()

	if err := s.Start(); err != nil {
		return fmt.Errorf("啟動服務 %q 失敗：%w", ServiceName, err)
	}
	return nil
}

// StopService sends a stop request to SyslogGuard and waits until it stops (up to 15s).
func StopService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("連線至 Windows 服務管理員失敗（請確認是否以系統管理員身分執行）：%w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		return fmt.Errorf("找不到服務 %q：%w", ServiceName, err)
	}
	defer s.Close()

	st, err := s.Query()
	if err != nil {
		return fmt.Errorf("查詢服務狀態失敗：%w", err)
	}
	if st.State == svc.Stopped {
		return nil
	}

	if _, err := s.Control(svc.Stop); err != nil {
		return fmt.Errorf("傳送停止指令至服務 %q 失敗：%w", ServiceName, err)
	}

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		st, err = s.Query()
		if err != nil {
			return fmt.Errorf("查詢服務狀態失敗：%w", err)
		}
		if st.State == svc.Stopped {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("等待服務 %q 停止逾時", ServiceName)
}

// ServiceStatus returns a human-readable Traditional Chinese status for SyslogGuard.
func ServiceStatus() (string, error) {
	m, err := mgr.Connect()
	if err != nil {
		return "", fmt.Errorf("連線至 Windows 服務管理員失敗：%w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return "未安裝", nil
		}
		return "", fmt.Errorf("查詢服務 %q 失敗：%w", ServiceName, err)
	}
	defer s.Close()

	st, err := s.Query()
	if err != nil {
		return "", fmt.Errorf("查詢服務狀態失敗：%w", err)
	}
	switch st.State {
	case svc.Stopped:
		return "已停止", nil
	case svc.StartPending:
		return "啟動中", nil
	case svc.StopPending:
		return "停止中", nil
	case svc.Running:
		return "執行中", nil
	case svc.ContinuePending:
		return "恢復中", nil
	case svc.PausePending:
		return "暫停中", nil
	case svc.Paused:
		return "已暫停", nil
	default:
		return fmt.Sprintf("未知 (%d)", st.State), nil
	}
}
