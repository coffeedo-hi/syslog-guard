package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"

	"syslog-guard/internal/alert"
	"syslog-guard/internal/config"
	"syslog-guard/internal/ilm"
	"syslog-guard/internal/ingest"
	"syslog-guard/internal/parser"
	"syslog-guard/internal/platform"
	"syslog-guard/internal/storage"
	"syslog-guard/internal/web"
)

type cliOptions struct {
	configPath string
	envPath    string
	noTray     bool
	noBrowser  bool
	listen     string
	udpAddr    string
	tcpAddr    string
}

type lazyStatsProvider struct {
	srv atomic.Pointer[ingest.Server]
}

func (p *lazyStatsProvider) Stats() ingest.PipelineStats {
	if s := p.srv.Load(); s != nil {
		return s.Stats()
	}
	return ingest.PipelineStats{}
}

func buildBrowserURL(listenAddr string) string {
	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		return "http://127.0.0.1:8080"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		if strings.HasPrefix(addr, ":") {
			port = strings.TrimPrefix(addr, ":")
			return "http://127.0.0.1:" + port
		}
		return "http://" + addr
	}
	cleanHost := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(host), "]"), "[")
	if cleanHost == "" || cleanHost == "0.0.0.0" || cleanHost == "::" {
		cleanHost = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(cleanHost, port)
}

func parseCommonFlags(fs *flag.FlagSet, opts *cliOptions) {
	fs.StringVar(&opts.configPath, "config", "config.yaml", "YAML 設定檔路徑")
	fs.StringVar(&opts.envPath, "env", ".env", "環境變數 .env 檔案路徑")
	fs.BoolVar(&opts.noTray, "no-tray", false, "停用系統列圖示，以主控台模式執行")
	fs.BoolVar(&opts.noBrowser, "no-browser", false, "啟動時不自動開啟瀏覽器")
	fs.StringVar(&opts.listen, "listen", "", "覆寫 Web 管理介面監聽位址（例如 127.0.0.1:8080）")
	fs.StringVar(&opts.udpAddr, "udp", "", "覆寫 Syslog UDP 監聽位址（例如 :514）")
	fs.StringVar(&opts.tcpAddr, "tcp", "", "覆寫 Syslog TCP 監聽位址（例如 :514）")
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "service":
			if err := runServiceCmd(os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "錯誤：%v\n", err)
				os.Exit(1)
			}
			return
		case "hash-password":
			if err := runHashPasswordCmd(os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "錯誤：%v\n", err)
				os.Exit(1)
			}
			return
		}
	}

	var opts cliOptions
	fs := flag.NewFlagSet("syslog-guard", flag.ExitOnError)
	parseCommonFlags(fs, &opts)
	_ = fs.Parse(os.Args[1:])

	// Support flags placed before subcommand (e.g., syslog-guard -config X service install).
	if rest := fs.Args(); len(rest) > 0 {
		switch rest[0] {
		case "service":
			if err := runServiceCmdWithDefaults(rest[1:], opts); err != nil {
				fmt.Fprintf(os.Stderr, "錯誤：%v\n", err)
				os.Exit(1)
			}
			return
		case "hash-password":
			if err := runHashPasswordCmd(rest[1:]); err != nil {
				fmt.Fprintf(os.Stderr, "錯誤：%v\n", err)
				os.Exit(1)
			}
			return
		default:
			fmt.Fprintf(os.Stderr, "未知的子指令：%s\n", rest[0])
			fmt.Fprintln(os.Stderr, "可用子指令：service install|uninstall|start|stop|status, hash-password")
			os.Exit(2)
		}
	}

	if err := runApp(opts); err != nil {
		log.Printf("SyslogGuard 啟動或執行失敗：%v", err)
		os.Exit(1)
	}
}

func runServiceCmd(args []string) error {
	return runServiceCmdWithDefaults(args, cliOptions{
		configPath: "config.yaml",
		envPath:    ".env",
	})
}

func runServiceCmdWithDefaults(args []string, defaults cliOptions) error {
	if len(args) == 0 {
		return errors.New("請指定服務動作：install | uninstall | start | stop | status")
	}
	action := strings.ToLower(args[0])
	opts := defaults
	fs := flag.NewFlagSet("service "+action, flag.ContinueOnError)
	parseCommonFlags(fs, &opts)
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	switch action {
	case "install":
		exePath, err := os.Executable()
		if err != nil {
			return fmt.Errorf("取得執行檔路徑失敗：%w", err)
		}
		absConfig, err := filepath.Abs(opts.configPath)
		if err != nil {
			return fmt.Errorf("解析 config 路徑失敗：%w", err)
		}
		absEnv, err := filepath.Abs(opts.envPath)
		if err != nil {
			return fmt.Errorf("解析 env 路徑失敗：%w", err)
		}
		svcArgs := []string{"-config", absConfig, "-env", absEnv}
		if opts.listen != "" {
			svcArgs = append(svcArgs, "-listen", opts.listen)
		}
		if opts.udpAddr != "" {
			svcArgs = append(svcArgs, "-udp", opts.udpAddr)
		}
		if opts.tcpAddr != "" {
			svcArgs = append(svcArgs, "-tcp", opts.tcpAddr)
		}
		if err := platform.InstallService(exePath, svcArgs); err != nil {
			return err
		}
		fmt.Printf("已成功安裝 Windows 服務：%s (%s)\n", platform.ServiceName, platform.ServiceDisplayName)
		fmt.Printf("使用設定檔：%s\n", absConfig)
		fmt.Printf("使用環境檔：%s\n", absEnv)
		return nil
	case "uninstall":
		if err := platform.UninstallService(); err != nil {
			return err
		}
		fmt.Printf("已成功移除 Windows 服務：%s\n", platform.ServiceName)
		return nil
	case "start":
		if err := platform.StartService(); err != nil {
			return err
		}
		fmt.Printf("已啟動 Windows 服務：%s\n", platform.ServiceName)
		return nil
	case "stop":
		if err := platform.StopService(); err != nil {
			return err
		}
		fmt.Printf("已停止 Windows 服務：%s\n", platform.ServiceName)
		return nil
	case "status":
		status, err := platform.ServiceStatus()
		if err != nil {
			return err
		}
		fmt.Printf("服務 %s 狀態：%s\n", platform.ServiceName, status)
		return nil
	default:
		return fmt.Errorf("未知的服務動作：%s（可用：install | uninstall | start | stop | status）", action)
	}
}

func runHashPasswordCmd(args []string) error {
	var password string
	fs := flag.NewFlagSet("hash-password", flag.ContinueOnError)
	fs.StringVar(&password, "password", "", "要雜湊的管理員密碼（留空則自標準輸入讀取）")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if password == "" {
		stat, _ := os.Stdin.Stat()
		if stat != nil && (stat.Mode()&os.ModeCharDevice) != 0 {
			fmt.Fprint(os.Stderr, "請輸入管理員密碼（輸入不會顯示）：")
			p, err := readPasswordNoEcho()
			fmt.Fprintln(os.Stderr)
			if err != nil {
				return err
			}
			password = p
		} else {
			raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
			if err != nil {
				return fmt.Errorf("讀取密碼失敗：%w", err)
			}
			password = strings.TrimRight(string(raw), "\r\n")
		}
	}

	if len(password) < 8 {
		return errors.New("密碼長度至少需 8 個字元")
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("產生 bcrypt 雜湊失敗：%w", err)
	}
	fmt.Println(string(hash))
	return nil
}

func readPasswordNoEcho() (string, error) {
	if runtime.GOOS == "windows" {
		if restore, ok := disableWindowsStdinEcho(); ok {
			defer restore()
		}
	}
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("讀取密碼失敗：%w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}

type runningApp struct {
	cfg         *config.Config
	store       *storage.Store
	alertEngine *alert.Engine
	heartbeat   *alert.HeartbeatMonitor
	archiver    *ilm.Archiver
	ingestSrv   *ingest.Server
	webSrv      *web.Server
	webURL      string
	cancelCtx   context.CancelFunc

	stopOnce sync.Once
}

func startApp(opts cliOptions) (*runningApp, error) {
	cfg, err := config.Load(opts.configPath, opts.envPath)
	if err != nil {
		return nil, fmt.Errorf("載入設定失敗：%w", err)
	}

	if opts.listen != "" {
		cfg.Server.ListenAddr = opts.listen
	}
	if opts.udpAddr != "" {
		cfg.Ingest.UDPAddr = opts.udpAddr
	}
	if opts.tcpAddr != "" {
		cfg.Ingest.TCPAddr = opts.tcpAddr
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("設定驗證失敗：%w", err)
	}

	store, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		return nil, fmt.Errorf("開啟資料庫失敗：%w", err)
	}

	appCtx, cancelCtx := context.WithCancel(context.Background())

	alertEngine := alert.NewEngine(cfg.Alert, cfg.Secrets, store)
	if err := alertEngine.Start(appCtx); err != nil {
		cancelCtx()
		_ = store.Close()
		return nil, fmt.Errorf("啟動告警引擎失敗：%w", err)
	}

	heartbeat := alert.NewHeartbeatMonitor(
		time.Duration(cfg.Alert.HeartbeatCheckSec)*time.Second,
		store.Devices,
		alertEngine.NotifyOffline,
	)
	heartbeat.Start(appCtx)

	archiver := ilm.NewArchiver(cfg.Storage, store)
	archiver.Start(appCtx)

	statsProvider := &lazyStatsProvider{}
	webSrv := web.NewServer(cfg, store, statsProvider, alertEngine, archiver)

	ingestSrv := ingest.NewServer(
		cfg.Ingest,
		parser.Parse,
		store.Events,
		store.Settings,
		alertEngine,
		heartbeat,
		webSrv.StreamHub(),
	)
	statsProvider.srv.Store(ingestSrv)

	if err := ingestSrv.Start(); err != nil {
		heartbeat.Stop()
		archiver.Stop()
		alertEngine.Stop()
		cancelCtx()
		_ = store.Close()
		return nil, fmt.Errorf("啟動 Syslog 收集服務失敗：%w", err)
	}

	if err := webSrv.Start(); err != nil {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
		_ = ingestSrv.Shutdown(shutCtx)
		shutCancel()
		heartbeat.Stop()
		archiver.Stop()
		alertEngine.Stop()
		cancelCtx()
		_ = store.Close()
		return nil, fmt.Errorf("啟動 Web 管理介面失敗：%w", err)
	}

	webURL := buildBrowserURL(cfg.Server.ListenAddr)
	log.Printf("SyslogGuard 已啟動 | 管理介面：%s | UDP：%v(%s) | TCP：%v(%s)",
		webURL, cfg.Ingest.EnableUDP, cfg.Ingest.UDPAddr, cfg.Ingest.EnableTCP, cfg.Ingest.TCPAddr)

	if cfg.InsecureLANWarning() {
		log.Printf("警告：Web 管理介面已對外開放（%s）但尚未設定管理員密碼（SYSLOG_ADMIN_PASSWORD_HASH）！", cfg.Server.ListenAddr)
	}

	return &runningApp{
		cfg:         cfg,
		store:       store,
		alertEngine: alertEngine,
		heartbeat:   heartbeat,
		archiver:    archiver,
		ingestSrv:   ingestSrv,
		webSrv:      webSrv,
		webURL:      webURL,
		cancelCtx:   cancelCtx,
	}, nil
}

func (a *runningApp) statusText() string {
	stats := a.ingestSrv.Stats()
	online, offline := 0, 0
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if kpi, err := a.store.Events.GetDashboardKPI(ctx, time.Now().UTC()); err == nil && kpi != nil {
		online = kpi.OnlineDevices
		offline = kpi.OfflineDevices
	}
	return fmt.Sprintf(
		"SyslogGuard 日誌守衛 執行狀態\n\n"+
			"管理介面：%s\n"+
			"Syslog UDP：%s\n"+
			"Syslog TCP：%s\n"+
			"佇列深度：%d / %d\n"+
			"已接收 / 已寫入：%d / %d\n"+
			"丟棄筆數：%d\n"+
			"線上 / 離線設備：%d / %d\n"+
			"熱資料保留天數：%d 天",
		a.webURL,
		orDisabled(a.cfg.Ingest.EnableUDP, a.cfg.Ingest.UDPAddr),
		orDisabled(a.cfg.Ingest.EnableTCP, a.cfg.Ingest.TCPAddr),
		stats.QueueDepth, stats.QueueCapacity,
		stats.ReceivedCount, stats.WrittenCount,
		stats.DroppedCount,
		online, offline,
		a.cfg.Storage.RetentionDays,
	)
}

func orDisabled(enabled bool, addr string) string {
	if !enabled {
		return "已停用"
	}
	return addr
}

func (a *runningApp) shutdown() {
	a.stopOnce.Do(func() {
		log.Printf("正在安全關閉 SyslogGuard（最多等待 15 秒）...")
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		// 1. Stop HTTP Server.
		if err := a.webSrv.Shutdown(ctx); err != nil {
			log.Printf("關閉 Web 服務時發生錯誤：%v", err)
		}
		// 2. Stop Ingest Server (stops listeners, drains bounded queue, flushes SQLite batch + dropped count).
		if err := a.ingestSrv.Shutdown(ctx); err != nil {
			log.Printf("關閉 Ingest 服務時發生錯誤：%v", err)
		}
		// 3. Stop Heartbeat, ILM Archiver, and Alert Engine.
		a.heartbeat.Stop()
		a.archiver.Stop()
		a.alertEngine.Stop()
		a.cancelCtx()
		// 4. Close SQLite cleanly.
		if err := a.store.Close(); err != nil {
			log.Printf("關閉 SQLite 資料庫時發生錯誤：%v", err)
		}
		log.Printf("SyslogGuard 已安全關閉。")
	})
}

func runApp(opts cliOptions) error {
	isSvc, err := platform.IsWindowsService()
	if err == nil && isSvc {
		return platform.RunService(func(stopCh <-chan struct{}) error {
			app, err := startApp(opts)
			if err != nil {
				return err
			}
			<-stopCh
			app.shutdown()
			return nil
		})
	}

	app, err := startApp(opts)
	if err != nil {
		return err
	}

	if !opts.noBrowser && app.cfg.Server.OpenBrowserOnStart {
		go func() {
			time.Sleep(300 * time.Millisecond)
			if err := platform.OpenBrowser(app.webURL); err != nil {
				log.Printf("無法自動開啟瀏覽器：%v", err)
			}
		}()
	}

	if opts.noTray || runtime.GOOS != "windows" {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		defer signal.Stop(sigCh)
		<-sigCh
		app.shutdown()
		return nil
	}

	// Also allow Ctrl+C / SIGTERM to exit the tray cleanly if still attached.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	doneCh := make(chan struct{})
	go func() {
		select {
		case <-sigCh:
			platform.RequestTrayQuit()
		case <-doneCh:
		}
	}()

	trayErr := platform.RunTray(platform.TrayOptions{
		Title:      "SyslogGuard 日誌守衛",
		WebURL:     app.webURL,
		StatusFunc: app.statusText,
		OnExit:     app.shutdown,
	})
	close(doneCh)
	signal.Stop(sigCh)
	app.shutdown()
	return trayErr
}
