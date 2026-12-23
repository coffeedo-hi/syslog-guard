<div align="center">
  <img src="docs/images/icon.png" alt="SyslogGuard Icon" width="96" />

  <h1>SyslogGuard 企業日誌守衛</h1>

  <p><strong>Windows 10 輕量級企業 Syslog 收集與繁體中文白話分析工具</strong><br />
  純 Go 開發・零 CGO・單一 <code>.exe</code> 執行檔・內建離線繁體中文 Web UI・系統匣與 Windows 服務雙模式</p>

  <p>
    <img src="https://img.shields.io/badge/Go-1.27+-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go" />
    <img src="https://img.shields.io/badge/CGO-0%20(Pure%20Go)-2EA44F?style=flat-square" alt="Zero CGO" />
    <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%20Server-0078D6?style=flat-square&logo=windows&logoColor=white" alt="Windows" />
    <img src="https://img.shields.io/badge/Database-SQLite%20WAL-003B57?style=flat-square&logo=sqlite&logoColor=white" alt="SQLite WAL" />
    <img src="https://img.shields.io/badge/UI-%E7%B9%81%E9%AB%94%E4%B8%AD%E6%96%87-1F6FEB?style=flat-square" alt="繁體中文" />
  </p>

  <p>
    <a href="https://github.com/coffeedo-hi/syslog-guard/releases/latest"><strong>⬇️ 下載最新 Windows 執行檔 (v1.0.0)</strong></a>
    &nbsp;|&nbsp;
    <a href="docs/USER_GUIDE.md"><strong>📖 完整繁體中文圖文使用手冊</strong></a>
  </p>
</div>

---

## 核心功能特色

- **單一執行檔、零外部依賴**：採用純 Go（`CGO_ENABLED=0`）與 `modernc.org/sqlite`（WAL 模式），透過 `//go:embed` 內嵌離線繁體中文 Web UI 與專屬品牌圖示，在 Windows 10 上免安裝 GCC、Node.js 或任何 Runtime。
- **Windows 原生雙模式**：雙擊 `syslog-guard.exe` 自動常駐右下角**系統匣小圖示（System Tray）**（純 Go Win32 API）；也支援一鍵註冊為 **Windows 系統服務** 開機背景常駐。
- **三大企業設備深度解析＋白話翻譯**：
  - **FortiGate 防火牆**：線性 O(n) KV 狀態機解析（防 ReDoS），支援流量、NAT、政策、SSL/IPSec VPN、IPS/AV/WebFilter 事件。
  - **Windows Server**：優先支援 **NXLog CE JSON**，並相容 CEF / Snare / 純文字；內建 `4624`、`4625`（含 SubStatus 錯誤碼如密碼錯誤、帳號鎖定）、`4634`、`4648`、`4672`、`4720`、`4726`、`4732`、`4740`、`4688`、`4698`、`7045` 等高風險事件白話翻譯。
  - **台灣常見商用 Switch / Hub**：支援 **ZyXEL**、**D-Link**、**Aruba / HPE**、**TP-Link Omada** 與通用交換器，自動辨識 Port 斷線/恢復、網路迴路（Loop/STP）、PoE 異常、廣播風暴、登入失敗與設定異動。
- **高併發接收與穩定性防護**：同時監聽 UDP / TCP 514（並預留 TLS 6514 / RFC 5425 介面），單封包限制 64KB、有界佇列背壓保護（記錄 `dropped_events_count`）、批次交易寫入與 15 秒 Graceful Shutdown 資料排空。
- **告警降噪與設備心跳監控**：支援風險等級、Event ID、滑動時間窗頻率閾值（如暴力破解偵測）與冷卻合併（Throttling）；追蹤各設備 `Last Seen`、滾動 `EPS` 與失聯提醒，支援 SMTP Email 與 **Generic JSON / Microsoft Teams / Slack / Discord / LINE** Webhook 範本。
- **ILM 分層儲存與 SHA-256 稽核**：超過保留天數（預設 14 天，可調 7–30 天）之熱資料自動按「日期／設備 IP」壓縮為 `.ndjson.gz`、計算 **SHA-256** 稽核雜湊，提供 Web UI 一鍵完整性驗算、安全下載與磁碟配額自動清理。
- **內建資安基線防護**：100% 參數化 SQL、零 `innerHTML` 防 Stored XSS、嚴格 CSP、UTF-8 BOM ＋ 防 CSV Injection 匯出、防 Path Traversal 歸檔存取、可選 bcrypt 管理員密碼登入（HttpOnly Cookie），且敏感憑證僅透過 `.env` / 環境變數注入。

---

## 程式介面與使用教學預覽

> 完整操作步驟、欄位判讀與設備端設定請見 **[完整繁體中文圖文使用手冊（docs/USER_GUIDE.md）](docs/USER_GUIDE.md)**。

### 1. 重點總覽（簡易模式 — 非 IT 使用者友善）
以紅／黃／綠狀態燈號、KPI 數字卡與情境式一鍵篩選（`全部重點`、`登入紀錄`、`安全攔截`、`帳號異動`、`設備狀態`）呈現白話事件說明，隱藏繁雜技術雜訊。

![SyslogGuard 重點總覽（簡易模式）](docs/images/01-dashboard-simple.png)

### 2. 專家模式與即時串流（Live Tail）
勾選「專家模式」即可展開來源/目的 IP、政策編號、EventID、動作等技術欄位，並開啟 SSE **即時串流（Live Tail）**即時監看新進事件（圖中展示 ZyXEL 廣播風暴、Windows 4740 帳號鎖定、FortiGate SSH 阻擋即時進入）。

![SyslogGuard 專家模式與即時串流](docs/images/05-expert-livetail.png)

### 3. 事件詳情與原始日誌檢視
點擊任一事件列會開啟詳情視窗，檢視白話摘要、結構化技術欄位、`extra_fields`（格式化 JSON）與完整 `raw_message`。

![SyslogGuard 事件詳情檢視](docs/images/02-expert-detail.png)

### 4. 設備存活監控（Heartbeat & EPS）
即時追蹤每台設備的最後上報時間、累計事件數與每秒事件數（EPS），並支援自訂離線逾時秒數與靜音狀態。

![SyslogGuard 設備存活監控](docs/images/03-devices.png)

### 5. 編輯設備中文別名與告警靜音
點擊「編輯」即可將 IP 命名為易讀的中文設備名稱（同步顯示於總覽清單），並調整失聯判定秒數或於維護時暫時靜音。

![SyslogGuard 編輯設備資訊](docs/images/06-device-edit.png)

### 6. 告警降噪規則與多渠道通知
內建高危險即時告警、暴力破解偵測與設備失聯提醒 3 條預設規則，支援 Web UI 直接新增／編輯／刪除規則、發送 Email / Webhook 測試通知，並完整記錄抑制合併次數。

![SyslogGuard 告警降噪規則與多渠道通知](docs/images/04-alerts.png)

### 7. ILM 冷儲存歸檔與 SHA-256 完整性稽核
超過保留天數的事件自動壓縮為 `.ndjson.gz` 並計算 SHA-256 雜湊，提供「立即執行歸檔」、一鍵「驗證 SHA-256」（`完整無誤` / `雜湊不符` / `檔案遺失`）與安全下載。

![SyslogGuard 歸檔稽核](docs/images/07-archives.png)

### 8. 系統設定與唯讀安全狀態
調整熱資料保留天數（7–30 天）、歸檔容量上限（MB）與預設 Webhook 範本，並即時檢視驗證、SMTP、Webhook 與監聽位址狀態（不顯示任何明文密碼或金鑰）。

![SyslogGuard 系統設定](docs/images/08-settings.png)

---

## 系統架構

```mermaid
flowchart LR
    subgraph Sources["日誌來源設備"]
        FG["FortiGate 防火牆\n(KV 格式)"]
        WIN["Windows Server\n(NXLog JSON / Snare / CEF)"]
        SW["商用 Switch / Hub\n(ZyXEL / D-Link / Aruba / TP-Link)"]
    end

    subgraph Ingest["接收層 (Max 64KB / Timeout)"]
        UDP["UDP :514"]
        TCP["TCP :514"]
        TLS["TLS :6514\n(RFC 5425 介面)"]
    end

    Q[("Bounded Channel\n有界佇列 + Backpressure\ndropped_events_count")]

    subgraph Workers["Worker Pool (兩階段解析與翻譯)"]
        S1["Stage 1: Syslog Header\n(RFC 5424 / 3164 / 容錯)"]
        S2["Stage 2: 設備分流 Parser\n(FortiGate / Windows / Switch)"]
        TR["繁中白話翻譯層\n(summary_zh / risk / category)"]
        AL["告警與心跳引擎\n(Throttling / EPS / Last Seen)"]
    end

    BW["Batch Writer\n(批次交易寫入)"]
    DB[("SQLite WAL\n(modernc.org/sqlite)")]
    ILM["ILM 歸檔排程\n(日期/IP .gz + SHA-256 + 配額)"]
    UI["內嵌繁體中文 Web UI\n(127.0.0.1:8080 / SSE Live Tail)"]
    NOTIFY["SMTP Email / Webhook\n(Teams / Slack / Discord / LINE / JSON)"]

    Sources --> Ingest --> Q --> S1 --> S2 --> TR --> BW --> DB
    TR --> AL --> NOTIFY
    TR -.->|SSE 推播| UI
    DB --> UI
    DB --> ILM
```

---

## 快速開始

### 1. 下載即用

從 [Releases 頁面](https://github.com/coffeedo-hi/syslog-guard/releases/latest) 下載以下檔案到同一個資料夾（例如 `C:\SyslogGuard\`）：
- `syslog-guard.exe`（Windows 10 / Server x64 單一執行檔）
- `config.example.yaml`（重新命名為 `config.yaml`）
- `default.env.example`（GitHub Release 會移除開頭的 `.`，下載後請重新命名為 `.env`）
- `nxlog.conf`（部署至 Windows Server 轉送端使用）

若從原始碼目錄操作，可先複製範例設定檔（若省略，程式也會以內建安全預設值啟動）：

```powershell
Copy-Item deploy\config.example.yaml config.yaml
Copy-Item deploy\.env.example .env
```

預設管理介面僅綁定本機 `http://127.0.0.1:8080`，Syslog 監聽 `UDP 514` 與 `TCP 514`。

### 2. 啟動模式

- **系統匣常駐模式（預設，適合直接雙擊執行檔）**  
  雙擊 `syslog-guard.exe`（或直接執行 `.\syslog-guard.exe`），程式會隱藏主控台視窗並在右下角系統列建立「**SyslogGuard 日誌守衛**」圖示，同時自動開啟瀏覽器管理介面。
  - **左鍵雙擊圖示**：開啟 Web 管理介面
  - **右鍵選單**：`開啟管理介面`、`檢視執行狀態`、`安全關閉`

- **主控台除錯模式（`-no-tray`）**  
  ```powershell
  .\syslog-guard.exe -no-tray -config config.yaml -env .env
  ```
  常用參數：
  - `-no-tray`：停用系統匣圖示，將日誌輸出至目前終端機
  - `-no-browser`：啟動時不自動開啟瀏覽器
  - `-listen 127.0.0.1:8080`：覆寫 Web 管理介面監聽位址
  - `-udp :514` / `-tcp :514`：覆寫 Syslog UDP / TCP 監聽位址

按 `Ctrl+C` 或透過系統匣「安全關閉」，皆會依序安全停止 Web、排空 Syslog 寫入佇列、停止告警與歸檔排程並關閉 SQLite 資料庫。

---

## 設定管理員密碼與 `.env`

若您打算將 `server.listen_addr` 改為區域網路位址（例如 `0.0.0.0:8080`），**強烈建議務必設定管理員密碼**（未設密碼開放內網時，畫面頂端會顯示安全警示橫幅）。

1. 產生 bcrypt 密碼雜湊（互動輸入時密碼不會顯示在螢幕上）：
   ```powershell
   .\syslog-guard.exe hash-password
   ```
2. 將輸出字串填入 `.env` 的 `SYSLOG_ADMIN_PASSWORD_HASH`：
   ```env
   SYSLOG_ADMIN_PASSWORD_HASH=$2a$10$xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
   ```
3. 建議同時在 `.env` 設定固定的 `SYSLOG_SESSION_SECRET`（否則每次重啟會自動產生新金鑰，已登入的瀏覽器需重新登入）。  
   所有敏感資訊（SMTP 密碼、Webhook URL / Token、管理員密碼雜湊）**僅**從 `.env` 或系統環境變數讀取，不會寫入 `config.yaml` 或資料庫。

---

## Windows 防火牆設定

請以**系統管理員身分**開啟 PowerShell，允許網路設備傳送 Syslog 至本機：

```powershell
# 允許 Syslog UDP 514
New-NetFirewallRule -DisplayName "SyslogGuard UDP 514" -Direction Inbound -Protocol UDP -LocalPort 514 -Action Allow

# 允許 Syslog TCP 514
New-NetFirewallRule -DisplayName "SyslogGuard TCP 514" -Direction Inbound -Protocol TCP -LocalPort 514 -Action Allow

# （選用）僅在需要從其他電腦開啟 Web 管理介面時執行，並務必先設定管理員密碼
New-NetFirewallRule -DisplayName "SyslogGuard Web 8080" -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow
```

> 若開啟 TLS Syslog（預設 `TCP 6514`），請一併放行對應連接埠。

---

## 安裝為 Windows 系統服務

以**系統管理員身分**開啟 PowerShell 執行（安裝時會自動將 `-config` 與 `-env` 轉成絕對路徑保存）：

```powershell
# 安裝服務（開機自動啟動）
.\syslog-guard.exe service install -config config.yaml -env .env

# 啟動 / 查詢狀態 / 停止 / 移除服務
.\syslog-guard.exe service start
.\syslog-guard.exe service status
.\syslog-guard.exe service stop
.\syslog-guard.exe service uninstall
```

安裝完成後亦可在 `services.msc` 中看到「**SyslogGuard 企業日誌守衛**」。服務模式下不會顯示系統匣圖示，也不會自動開啟瀏覽器。

---

## 設備端轉送設定指南

以下範例假設 SyslogGuard 主機 IP 為 `192.168.1.50`。

### FortiGate 防火牆

```text
config log syslogd setting
    set status enable
    set server "192.168.1.50"
    set mode udp
    set port 514
    set format default
end
```

若希望改用更可靠的 TCP 傳輸，可將 `mode` 設為 `reliable`。

### Windows Server（使用 NXLog CE）

1. 在 Windows Server 安裝 [NXLog Community Edition](https://nxlog.co/)。
2. 將本專案提供的 [`deploy/nxlog/nxlog.conf`](deploy/nxlog/nxlog.conf) 複製到 `C:\Program Files\nxlog\conf\nxlog.conf`。
3. 編輯設定檔中的 `Host` 為 SyslogGuard 主機 IP（`192.168.1.50`），並依需求選擇 `om_tcp` 或 `om_udp`（連接埠 `514`）。
4. 重新啟動 Windows 服務 `nxlog`。

### 網路交換器（ZyXEL / D-Link / Aruba / HPE / TP-Link Omada）

- **ZyXEL**：CLI 執行 `logging host 192.168.1.50`，或在 Web UI 的 `Management > Log Settings > Syslog` 啟用並填入 `192.168.1.50`（UDP 514）。
- **D-Link**：Web UI 前往 `Management > System Log Settings`，新增 Syslog Server `192.168.1.50`、Port `514`，嚴重層級建議至少選 `Informational`。
- **Aruba / HPE（ArubaOS-Switch / Comware / ProCurve）**：CLI 執行 `logging 192.168.1.50`（或 `info-center loghost 192.168.1.50`）。
- **TP-Link Omada**：於 Omada Controller 前往 `Settings > Site > Remote Logging`，開啟 Syslog 並輸入 `192.168.1.50`、Port `514`。

---

## 從原始碼建置

確認已安裝 Go（`C:\Program Files\Go\bin\go.exe`），於專案根目錄執行 PowerShell 建置腳本：

```powershell
.\scripts\build.ps1
```

建置腳本會依序執行：
1. 設定 `CGO_ENABLED=0` 並檢查 Go 版本。
2. 執行 `cmd/genicon` 產生包含 16 / 32 / 48 / 256 尺寸的 `assets/icon.ico`。
3. 複製圖示至 `internal/web/assets/favicon.ico`，確保執行檔與網頁圖示一致。
4. 透過 `github.com/akavel/rsrc` 產生 `cmd/syslog-guard/rsrc_windows_amd64.syso`（內嵌圖示資源 ID 1）。
5. 執行 `go vet ./...` 與 `go test ./...`。
6. 建置單一最佳化執行檔 `syslog-guard.exe`。

---

## 授權與免責聲明

本專案供企業內部維運與資安日誌稽核使用。若開放管理介面至區域網路或網際網路，請務必設定強密碼並搭配反向代理或防火牆限制存取來源。
