# SyslogGuard 完整圖文使用手冊

<p align="center">
  <img src="images/icon.png" alt="SyslogGuard Icon" width="72" />
</p>

本手冊專為 **Windows 10 / Windows Server** 使用者設計，涵蓋從下載部署、非 IT 主管日常判讀，到 IT 資安調查、告警整合、冷資料稽核與 Windows 系統服務常駐的完整操作步驟。

---

## 目錄

1. [下載與 5 分鐘快速部署](#1-下載與-5-分鐘快速部署)
2. [非 IT 使用者日常判讀指南（重點總覽）](#2-非-it-使用者日常判讀指南重點總覽)
3. [IT 資安調查：專家模式、即時串流與事件詳情](#3-it-資安調查專家模式即時串流與事件詳情)
4. [設備管理與心跳失聯監控](#4-設備管理與心跳失聯監控)
5. [告警降噪規則與 Email / Webhook 整合](#5-告警降噪規則與-email--webhook-整合)
6. [ILM 冷資料歸檔與 SHA-256 稽核驗章](#6-ilm-冷資料歸檔與-sha-256-稽核驗章)
7. [系統設定、內網安全加固與 Windows 服務常駐](#7-系統設定內網安全加固與-windows-服務常駐)
8. [設備端轉送設定速查與常見問題 FAQ](#8-設備端轉送設定速查與常見問題-faq)

---

## 1. 下載與 5 分鐘快速部署

### 步驟 1：下載並整理檔案

前往 [GitHub Releases 最新版本](https://github.com/coffeedo-hi/syslog-guard/releases/latest) 下載以下 4 個檔案，統一放入同一個資料夾（建議 `C:\SyslogGuard\`）：

| 下載檔名 | 放置後建議檔名 | 用途 |
|---|---|---|
| `syslog-guard.exe` | `syslog-guard.exe` | 主程式（單一執行檔，免安裝任何環境） |
| `config.example.yaml` | `config.yaml` | 監聽埠、佇列、保留天數、SMTP 主機等非敏感設定 |
| `default.env.example` | `.env` | **管理員密碼雜湊、SMTP 密碼、Webhook URL / Token**（GitHub 會自動去掉開頭的點，下載後請改回 `.env`） |
| `nxlog.conf` | 複製到 Windows Server 的 `C:\Program Files\nxlog\conf\nxlog.conf` | 讓 Windows Server 以 JSON 格式轉送事件紀錄 |

> [!TIP]
> 若只想先試跑體驗，**不建立 `config.yaml` 與 `.env` 也能直接雙擊啟動**，程式會套用安全預設值（僅綁定本機 `127.0.0.1:8080`，Syslog 監聽 UDP/TCP 514）。

### 步驟 2：放行 Windows 防火牆連接埠

以**系統管理員身分**開啟 PowerShell，允許防火牆、交換器與伺服器把日誌傳到本機：

```powershell
# 允許 Syslog UDP 514
New-NetFirewallRule -DisplayName "SyslogGuard UDP 514" -Direction Inbound -Protocol UDP -LocalPort 514 -Action Allow

# 允許 Syslog TCP 514
New-NetFirewallRule -DisplayName "SyslogGuard TCP 514" -Direction Inbound -Protocol TCP -LocalPort 514 -Action Allow

# （選用）若要讓內網其他電腦瀏覽 Web UI，才需開啟 TCP 8080（務必先設定管理員密碼！）
New-NetFirewallRule -DisplayName "SyslogGuard Web 8080" -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow
```

### 步驟 3：啟動程式

- **一般桌面模式（推薦）**：直接雙擊 `syslog-guard.exe`。程式會自動隱藏黑色終端機視窗，常駐於桌面右下角**系統匣小圖示（System Tray）**並自動開啟瀏覽器 `http://127.0.0.1:8080`。
  - **左鍵雙擊圖示**：重新開啟瀏覽器管理介面
  - **右鍵點擊圖示**：`開啟管理介面`、`檢視執行狀態`、`安全關閉`
- **主控台除錯模式**：若要即時觀察啟動紀錄，可執行：
  ```powershell
  .\syslog-guard.exe -no-tray -config config.yaml -env .env
  ```
  常用參數：`-no-tray`（停用系統匣）、`-no-browser`（不自動開瀏覽器）、`-listen 127.0.0.1:8080`、`-udp :514`、`-tcp :514`。

> [!IMPORTANT]
> 關閉程式時請使用系統匣右鍵的「**安全關閉**」或在終端機按 `Ctrl+C`，系統會先停止接收新連線，並將佇列內剩餘事件完整寫入 SQLite 資料庫後才結束。

---

## 2. 非 IT 使用者日常判讀指南（重點總覽）

打開瀏覽器進入 `http://127.0.0.1:8080`，預設即為非 IT 也能一眼看懂的「**重點總覽 — 簡易模式**」。

![重點總覽（簡易模式）](images/01-dashboard-simple.png)

### 頂部系統狀態燈號判讀

| 燈號 | 狀態說明 | 建議動作 |
|---|---|---|
| 🟢 **綠燈** | 目前系統與所有設備運作正常 | 維持例行巡檢即可 |
| 🟡 **黃燈** | 今日出現登入失敗、安全攔截或有設備離線 | 點擊對應 KPI 卡片下方情境按鈕檢視事件來源 |
| 🔴 **紅燈** | 今日發生**高危險**事件或系統遭遇 Log Storm 丟棄封包 | 立即點開紅色「危險」列確認攻擊來源、帳號與處置方式 |

### 四張 KPI 統計卡與一鍵情境篩選

- **KPI 數字卡**：
  - `今日攔截可疑連線`：防火牆阻擋或 IPS/AV/WebFilter 安全攔截次數。
  - `今日登入失敗`：VPN、Windows 伺服器或交換器管理介面登入失敗次數。
  - `今日高危險事件`：需立即檢視的嚴重威脅（如入侵攻擊、可疑 PowerShell、網路迴路、廣播風暴）。
  - `設備存活狀態`：目前在線設備數／納管總設備數（並於橫幅右側即時顯示佇列負載 `佇列：0 / 16384`）。
- **一鍵情境按鈕**：
  - `全部重點`：自動隱藏日常雜訊（`正常`等級），只呈現需注意的`提醒`、`警告`、`危險`事件。
  - `登入紀錄`：集中檢視 VPN、遠端桌面、本機登入成功／失敗與權限指派紀錄。
  - `安全攔截`：防火牆阻擋、入侵偵測（IPS）、防毒與網路迴路（Loop）事件。
  - `帳號異動`：新增／刪除帳號、加入群組、帳號鎖定等高敏異動。
  - `設備狀態`：Port 斷線／恢復、PoE 異常、設定變更、排程工作與新系統服務安裝。
- **匯出 CSV**：點擊右上角「**匯出 CSV**」會下載含 **UTF-8 BOM** 的 `.csv` 檔，台灣版 Microsoft Excel 直接開啟不亂碼，且所有欄位皆已自動進行 **CSV Injection（公式注入）防護**。

---

## 3. IT 資安調查：專家模式、即時串流與事件詳情

### 開啟「專家模式」與「即時串流（Live Tail）」

勾選篩選列右側的「**專家模式**」，介面會立即展開以下進階功能：

1. **進階篩選條件**：可依「廠牌」（FortiGate / Microsoft / ZyXEL / D-Link / Aruba / HPE / TP-Link）、「風險等級」或「僅顯示解析異常（`parse_error = true`）」交叉查詢。
2. **技術欄位**：資料表新增 `來源 IP`、`目的 IP`、`原則編號（Policy ID）`、`EventID`、`動作`、`使用者`、`介面` 與解析狀態。
3. **即時串流（Live Tail）**：點擊「**開啟即時串流**」，系統會透過 SSE 連線即時推播新進日誌，狀態標籤顯示綠色「**即時串流中**」（支援「暫停串流」與「清除畫面」）。

![專家模式與即時串流 Live Tail](images/05-expert-livetail.png)

> [!NOTE]
> Live Tail 採有界緩衝設計，若瀏覽器畫面暫停或網路較慢，絕不會阻塞後端 Syslog 接收與資料庫寫入管線。

### 檢視事件詳細資訊與原始日誌

點擊資料表中的**任一筆事件列**，即可開啟「**事件詳細資訊**」視窗：

![事件詳細資訊視窗](images/02-expert-detail.png)

- **白話摘要**：頂部藍底區塊再次呈現繁體中文說明。
- **結構化欄位**：列出事件編號、風險等級、UTC 與本地時間、設備別名／IP／主機名稱、廠牌與產品、動作／類型、來源與目的 `IP:Port`、網路介面、原則編號、`EventID`、`Facility / Severity`。
- **延伸技術欄位（`extra_fields`）**：以格式化 JSON 完整保留所有設備特有欄位（如 FortiGate 的 `attack`、`devid`、`dstintf`、`logid`、`url`，Windows 的 `command_line`、`parent_process_name`、`sub_status`）。
- **原始 Syslog 訊息（`raw_message`）**：往下捲動即可看到設備端送出的未修改原始封包，解析失敗的異常日誌也會完整留存供除錯分析。

---

## 4. 設備管理與心跳失聯監控

切換至頂部的「**設備監控**」分頁，即可檢視所有曾上報 Syslog 的設備：

![設備存活監控清單](images/03-devices.png)

- **狀態燈**：綠色 `在線`／紅色 `離線`（依各設備的 `離線逾時(秒)` 自動判定）。
- **即時指標**：顯示最後上報時間（自動轉為瀏覽器當地時區）、累計事件數與滾動 60 秒計算的 **目前 EPS（每秒事件數）**。

### 設定設備中文別名與靜音

點擊任一設備列右側的「**編輯**」，開啟「**編輯設備資訊**」視窗：

![編輯設備資訊視窗](images/06-device-edit.png)

1. **自訂設備別名**：輸入非 IT 同仁一眼就懂的名稱（例如 `台北總部 FortiGate 核心防火牆`、`3F 財務部交換器`）。儲存後，「重點總覽」清單也會同步顯示這個中文名稱。
2. **離線判定逾時秒數**：預設 `600` 秒（10 分鐘），可於 `30`～`86400` 秒間彈性調整（對偶爾才送日誌的設備可設長一點）。
3. **靜音此設備的失聯告警**：設備進行例行維護或關機測試時可勾選靜音，避免發出不必要的失聯通知。

---

## 5. 告警降噪規則與 Email / Webhook 整合

切換至「**告警通知**」分頁，可管理告警規則、發送測試通知與稽核歷史觸發紀錄：

![告警降噪規則與多渠道通知](images/04-alerts.png)

### 內建預設規則

系統初次啟動會自動建立 3 條實用規則：
1. **高危險安全事件即時告警**：風險等級為`危險`即觸發（冷卻時間 300 秒）。
2. **暴力破解偵測（5分鐘內同來源登入失敗超過10次）**：以 `src_ip` 分組進行滑動視窗計數，超過門檻立即告警（冷卻時間 900 秒）。
3. **設備失聯提醒**：任一未靜音設備逾時未回報日誌時觸發（冷卻時間 1800 秒）。

> [!TIP]
> **降噪冷卻（Throttling）機制**：冷卻期內重複出現的相似告警會自動合併計數，不會洗爆您的信箱或通訊群組；下次再度觸發時會於訊息中標註 `（冷卻期間已合併抑制 N 筆相似事件）` 並記錄於「抑制次數」欄位。

### 設定 SMTP Email 與 Webhook（透過 `.env`）

所有密碼、Token 與 Webhook URL **一律只讀取 `.env` 或環境變數**，絕不寫入資料庫或顯示在網頁介面上。編輯 `.env` 填入所需通道（並於 `config.yaml` 填入非敏感的 SMTP 主機與收件人）後重啟程式：

```env
# SMTP 寄件密碼（搭配 config.yaml 的 alert.smtp_host / smtp_user / smtp_to）
SYSLOG_SMTP_PASSWORD=your_smtp_password

# Webhook 目標網址與選用 Token（支援 Generic JSON / Teams / Slack / LINE / Discord）
SYSLOG_WEBHOOK_URL=https://hooks.slack.com/services/xxx/yyy/zzz
SYSLOG_WEBHOOK_TOKEN=
```

設定完成後，在「**測試告警發送**」區塊點選「**發送測試 Email**」，或選擇範本（`Generic JSON`、`Microsoft Teams`、`Slack`、`LINE`、`Discord`）後點選「**發送測試 Webhook**」，即可立即驗證連線是否成功！

---

## 6. ILM 冷資料歸檔與 SHA-256 稽核驗章

切換至「**歸檔稽核**」分頁，管理長期留存的歷史日誌壓縮檔：

![冷儲存歸檔與完整性稽核](images/07-archives.png)

### 自動化歸檔與防竄改機制

1. **自動壓縮分層**：系統排程（預設每 60 分鐘）會將超過保留天數（預設 14 天）的熱資料，依「UTC 日期／設備 IP」匯出並壓縮為 `<archive_dir>/<YYYY-MM-DD>/<ip>.ndjson.gz`。
2. **SHA-256 稽核紀錄**：每次建立或合併歸檔檔時，皆會計算 64 字元 SHA-256 雜湊值寫入資料庫，並釋放 SQLite 熱資料空間。
3. **立即執行歸檔**：若您剛調整完保留天數或想馬上備份，可點擊右上角「**立即執行歸檔**」。
4. **一鍵驗證完整性**：點擊任一歸檔列的「**驗證 SHA-256**」，系統會重新計算硬碟上 `.gz` 檔案的雜湊並比對資料庫紀錄：
   - 🟢 **完整無誤**：檔案內容與歸檔當下完全一致。
   - 🔴 **雜湊不符（疑似竄改）**：檔案內容已被修改或損毀，請立即進行資安調查。
   - 🟡 **檔案遺失**／**已清理**：檔案不存在或已依磁碟配額自動回收。
5. **安全下載**：點擊「**下載**」即可取得 `.ndjson.gz` 檔案（後端內建嚴格 Path Traversal 校驗，阻擋任何非法路徑存取）。

---

## 7. 系統設定、內網安全加固與 Windows 服務常駐

切換至「**系統設定**」分頁可動態調整保留策略，並檢視唯讀的安全狀態：

![系統設定與唯讀安全狀態](images/08-settings.png)

### 動態設定說明

- **熱資料保留天數（7–30 天）**：決定 SQLite 內保留幾天可供網頁直接搜尋。
- **歸檔容量上限（MB）**：超過此配額時，系統會自動從**最舊的歸檔檔**開始清理以保護硬碟空間。
- **預設 Webhook 範本**：新增規則時的預設通知格式。
- **系統安全與外部服務狀態（唯讀）**：快速確認管理員密碼驗證、SMTP 與 Webhook 是否已正確從 `.env` 載入，以及目前網頁監聽位址（絕不回傳明文金鑰）。

### 開放內網存取時的安全加固（必做！）

1. 產生管理員密碼的 bcrypt 雜湊（輸入時密碼不顯示於畫面）：
   ```powershell
   .\syslog-guard.exe hash-password
   ```
2. 將雜湊值寫入 `.env`（並建議同步填入固定隨機字串作為 `SYSLOG_SESSION_SECRET`，避免每次重啟登出）：
   ```env
   SYSLOG_ADMIN_PASSWORD_HASH=$2a$10$xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
   SYSLOG_SESSION_SECRET=請填入至少32字元的隨機字串
   ```
3. 將 `config.yaml` 中的 `server.listen_addr` 改為 `0.0.0.0:8080` 並重啟。
   > 若改為監聽非本機位址但尚未設定管理員密碼，網頁頂部會自動跳出安全警示橫幅提醒您補齊驗證。

### 註冊為 Windows 系統服務（開機自動背景執行）

以**系統管理員身分**開啟 PowerShell：

```powershell
# 安裝服務（會自動保存 -config 與 -env 的絕對路徑）
.\syslog-guard.exe service install -config config.yaml -env .env

# 啟動 / 查詢狀態 / 停止 / 移除服務
.\syslog-guard.exe service start
.\syslog-guard.exe service status
.\syslog-guard.exe service stop
.\syslog-guard.exe service uninstall
```

---

## 8. 設備端轉送設定速查與常見問題 FAQ

### 設備端轉送設定速查（假設 SyslogGuard 主機為 `192.168.1.50`）

| 設備類型 | 設定方式 |
|---|---|
| **FortiGate 防火牆** | CLI：`config log syslogd setting` → `set status enable`、`set server "192.168.1.50"`、`set mode udp`（或 `reliable` 改 TCP）、`set port 514`、`set format default` → `end` |
| **Windows Server** | 安裝 [NXLog CE](https://nxlog.co/) → 將 `nxlog.conf` 複製至 `C:\Program Files\nxlog\conf\nxlog.conf` → 修改 `Host` 為 `192.168.1.50` → 重啟 `nxlog` 服務 |
| **ZyXEL 交換器** | CLI：`logging host 192.168.1.50`（或 Web UI：`Management > Log Settings > Syslog`，UDP 514） |
| **D-Link 交換器** | Web UI：`Management > System Log Settings` → 新增 `192.168.1.50:514`，等級建議至少選 `Informational` |
| **Aruba / HPE 交換器** | CLI：`logging 192.168.1.50`（Comware：`info-center loghost 192.168.1.50`） |
| **TP-Link Omada** | Controller：`Settings > Site > Remote Logging` → 填入 `192.168.1.50:514` |

### 常見問題 FAQ

- **Q：啟動後收不到設備日誌怎麼辦？**  
  1. 確認 Windows 防火牆已放行 **UDP 514** 與 **TCP 514**。  
  2. 確認本機沒有其他 Syslog 軟體佔用 514 埠（可改用 `-no-tray` 查看啟動訊息）。  
  3. 切換到「專家模式」勾選「僅顯示解析異常」，確認封包是否已抵達但格式異常。
- **Q：瀏覽器顯示的系統時間跟我設定的時區不一致？**  
  後端與資料庫一律以 **UTC** 儲存所有時間；前端網頁會自動依您瀏覽器／作業系統時區（如台灣 `UTC+8`）轉換顯示。
- **Q：忘記管理員密碼怎麼辦？**  
  重新執行 `.\syslog-guard.exe hash-password` 產生新雜湊，替換 `.env` 中的 `SYSLOG_ADMIN_PASSWORD_HASH` 後重新啟動即可。
- **Q：可以把整個 `SyslogGuard` 資料夾搬到另一台電腦嗎？**  
  可以！程式完全零外部依賴，直接複製執行檔、`config.yaml`、`.env` 與 `data/` 資料夾即可無痛遷移（若已註冊 Windows 服務，在新主機重新執行 `service install` 與 `service start` 即可）。
