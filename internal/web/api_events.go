package web

import (
	"database/sql"
	"encoding/csv"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"syslog-guard/internal/model"
)

const (
	defaultEventsLimit = 50
	maxEventsLimit     = 1000
	csvExportMaxRows   = 50000
)

type eventListResponse struct {
	Items  []model.SyslogEvent `json:"items"`
	Total  int64               `json:"total"`
	Limit  int                 `json:"limit"`
	Offset int                 `json:"offset"`
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	kpi, err := s.store.Events.GetDashboardKPI(r.Context(), time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "讀取總覽統計失敗")
		return
	}

	if s.pipeline != nil {
		stats := s.pipeline.Stats()
		kpi.QueueDepth = stats.QueueDepth
		kpi.QueueCapacity = stats.QueueCapacity
		if stats.DroppedCount > kpi.DroppedEventsCount {
			kpi.DroppedEventsCount = stats.DroppedCount
		}
	}

	kpi.InsecureLANWarning = s.cfg.InsecureLANWarning()
	kpi.SystemStatus, kpi.StatusReasonZH = evaluateTrafficLight(kpi)

	writeJSON(w, http.StatusOK, kpi)
}

func evaluateTrafficLight(kpi *model.DashboardKPI) (string, string) {
	var redReasons []string
	if kpi.TodayDangerCount > 0 {
		redReasons = append(redReasons, fmt.Sprintf("今日發生 %d 筆高危險事件", kpi.TodayDangerCount))
	}
	if kpi.DroppedEventsCount > 0 {
		redReasons = append(redReasons, fmt.Sprintf("累計遺失 %d 筆日誌（佇列滿載）", kpi.DroppedEventsCount))
	}
	if len(redReasons) > 0 {
		return "red", strings.Join(redReasons, "；")
	}

	var yellowReasons []string
	if kpi.OfflineDevices > 0 {
		yellowReasons = append(yellowReasons, fmt.Sprintf("有 %d 台設備失聯", kpi.OfflineDevices))
	}
	if kpi.TodayLoginFailCount > 0 {
		yellowReasons = append(yellowReasons, fmt.Sprintf("今日有 %d 次登入失敗", kpi.TodayLoginFailCount))
	}
	if kpi.TodayBlockedCount > 0 {
		yellowReasons = append(yellowReasons, fmt.Sprintf("今日已攔截 %d 筆可疑連線", kpi.TodayBlockedCount))
	}
	if len(yellowReasons) > 0 {
		return "yellow", strings.Join(yellowReasons, "；")
	}

	return "green", "目前系統與所有設備運作正常"
}

func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request) {
	filter := parseEventFilter(r)

	items, total, err := s.store.Events.QueryEvents(r.Context(), filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查詢事件清單失敗")
		return
	}

	writeJSON(w, http.StatusOK, eventListResponse{
		Items:  items,
		Total:  total,
		Limit:  filter.Limit,
		Offset: filter.Offset,
	})
}

func (s *Server) handleGetEvent(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "無效的事件編號")
		return
	}

	ev, err := s.store.Events.GetEventByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "找不到指定的事件")
			return
		}
		writeError(w, http.StatusInternalServerError, "讀取事件明細失敗")
		return
	}

	writeJSON(w, http.StatusOK, ev)
}

func (s *Server) handleExportEventsCSV(w http.ResponseWriter, r *http.Request) {
	filter := parseEventFilter(r)

	events, err := s.store.Events.QueryForExport(r.Context(), filter, csvExportMaxRows)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "匯出 CSV 失敗")
		return
	}

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="syslog-events.csv"`)
	w.WriteHeader(http.StatusOK)

	// Write UTF-8 BOM so Microsoft Excel on Taiwan Windows detects UTF-8 automatically.
	if _, err := w.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil {
		return
	}

	cw := csv.NewWriter(w)
	header := []string{
		"事件編號", "發生時間(UTC)", "接收時間(UTC)", "風險等級", "事件分類",
		"設備名稱", "設備IP", "設備主機名稱", "廠牌", "白話事件說明",
		"動作", "來源IP", "來源埠", "目的IP", "目的埠",
		"使用者", "介面", "原則編號", "EventID", "解析異常", "原始訊息",
	}
	_ = cw.Write(header)

	for _, ev := range events {
		deviceName := ev.DeviceDisplayName
		if deviceName == "" {
			deviceName = ev.SourceHost
		}
		if deviceName == "" {
			deviceName = ev.SourceIP
		}
		parseErrText := "否"
		if ev.ParseError {
			parseErrText = "是"
		}
		srcPort := ""
		if ev.SrcPort > 0 {
			srcPort = strconv.Itoa(ev.SrcPort)
		}
		dstPort := ""
		if ev.DstPort > 0 {
			dstPort = strconv.Itoa(ev.DstPort)
		}

		row := []string{
			EscapeCSVCell(strconv.FormatInt(ev.ID, 10)),
			EscapeCSVCell(ev.EventTime),
			EscapeCSVCell(ev.ReceivedAt),
			EscapeCSVCell(ev.RiskLevelZH),
			EscapeCSVCell(ev.CategoryZH),
			EscapeCSVCell(deviceName),
			EscapeCSVCell(ev.SourceIP),
			EscapeCSVCell(ev.SourceHost),
			EscapeCSVCell(ev.Vendor),
			EscapeCSVCell(ev.SummaryZH),
			EscapeCSVCell(ev.Action),
			EscapeCSVCell(ev.SrcIP),
			EscapeCSVCell(srcPort),
			EscapeCSVCell(ev.DstIP),
			EscapeCSVCell(dstPort),
			EscapeCSVCell(ev.UserName),
			EscapeCSVCell(ev.InterfaceName),
			EscapeCSVCell(ev.PolicyID),
			EscapeCSVCell(ev.EventID),
			EscapeCSVCell(parseErrText),
			EscapeCSVCell(ev.RawMessage),
		}
		if err := cw.Write(row); err != nil {
			return
		}
	}
	cw.Flush()
}

func parseEventFilter(r *http.Request) model.EventFilter {
	q := r.URL.Query()
	f := model.EventFilter{
		Vendor:      strings.TrimSpace(q.Get("vendor")),
		SourceIP:    strings.TrimSpace(q.Get("source_ip")),
		RiskLevelZH: strings.TrimSpace(q.Get("risk")),
		CategoryZH:  strings.TrimSpace(q.Get("category")),
		Keyword:     strings.TrimSpace(q.Get("q")),
		FromUTC:     normalizeTimeParam(q.Get("from")),
		ToUTC:       normalizeTimeParam(q.Get("to")),
		Limit:       defaultEventsLimit,
		Offset:      0,
	}

	pe := strings.ToLower(strings.TrimSpace(q.Get("parse_error")))
	if pe == "1" || pe == "true" || pe == "yes" {
		f.ParseErrorOnly = true
	}

	switch strings.ToLower(strings.TrimSpace(q.Get("preset"))) {
	case "important":
		if f.RiskLevelZH == "" && !f.ParseErrorOnly {
			f.OnlyImportant = true
		}
	case "login":
		f.CategoryZH = model.CatLogin
	case "security":
		f.CategoryZH = model.CatSecurityBlock
	case "account":
		f.CategoryZH = model.CatAccountChange
	case "device":
		f.CategoryZH = model.CatDeviceStatus
	}

	if v := strings.TrimSpace(q.Get("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			if n > maxEventsLimit {
				n = maxEventsLimit
			}
			f.Limit = n
		}
	}
	if v := strings.TrimSpace(q.Get("offset")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			f.Offset = n
		}
	}
	return f
}

func normalizeTimeParam(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return model.FormatUTC(t)
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return model.FormatUTC(t)
	}
	return s
}
