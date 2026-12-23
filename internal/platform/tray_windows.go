//go:build windows

package platform

import (
	"errors"
	"fmt"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	defaultTrayTitle = "SyslogGuard 日誌守衛"

	wmNull          = 0x0000
	wmDestroy       = 0x0002
	wmClose         = 0x0010
	wmApp           = 0x8000
	wmTrayCallback  = wmApp + 1
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	mfString    = 0x00000000
	mfSeparator = 0x00000800

	tpmRightButton = 0x0002
	tpmNoNotify    = 0x0080
	tpmReturnCmd   = 0x0100

	swShowNormal = 1

	mbOK              = 0x00000000
	mbIconInformation = 0x00000040

	idiShield = 32518

	menuIDOpen   = 1001
	menuIDStatus = 1002
	menuIDExit   = 1003
)

var (
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	user32   = windows.NewLazySystemDLL("user32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")

	procFreeConsole          = kernel32.NewProc("FreeConsole")
	procGetModuleHandleW     = kernel32.NewProc("GetModuleHandleW")
	procRegisterClassExW     = user32.NewProc("RegisterClassExW")
	procUnregisterClassW     = user32.NewProc("UnregisterClassW")
	procCreateWindowExW      = user32.NewProc("CreateWindowExW")
	procDestroyWindow        = user32.NewProc("DestroyWindow")
	procDefWindowProcW       = user32.NewProc("DefWindowProcW")
	procGetMessageW          = user32.NewProc("GetMessageW")
	procTranslateMessage     = user32.NewProc("TranslateMessage")
	procDispatchMessageW     = user32.NewProc("DispatchMessageW")
	procPostMessageW         = user32.NewProc("PostMessageW")
	procPostQuitMessage      = user32.NewProc("PostQuitMessage")
	procLoadIconW            = user32.NewProc("LoadIconW")
	procCreatePopupMenu      = user32.NewProc("CreatePopupMenu")
	procAppendMenuW          = user32.NewProc("AppendMenuW")
	procTrackPopupMenu       = user32.NewProc("TrackPopupMenu")
	procDestroyMenu          = user32.NewProc("DestroyMenu")
	procGetCursorPos         = user32.NewProc("GetCursorPos")
	procSetForegroundWindow  = user32.NewProc("SetForegroundWindow")
	procMessageBoxW          = user32.NewProc("MessageBoxW")
	procRegisterWindowMsgW   = user32.NewProc("RegisterWindowMessageW")
	procShellNotifyIconW     = shell32.NewProc("Shell_NotifyIconW")
	procShellExecuteW        = shell32.NewProc("ShellExecuteW")
)

type wndClassExW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type point struct {
	X int32
	Y int32
}

type msg struct {
	HWnd     uintptr
	Message  uint32
	WParam   uintptr
	LParam   uintptr
	Time     uint32
	Pt       point
	LPrivate uint32
}

type notifyIconDataW struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         windows.GUID
	HBalloonIcon     uintptr
}

// TrayOptions configures the Windows system tray icon and menu callbacks.
type TrayOptions struct {
	Title      string
	WebURL     string
	StatusFunc func() string
	OnExit     func()
}

type trayState struct {
	opts             TrayOptions
	hwnd             uintptr
	nid              notifyIconDataW
	wmTaskbarCreated uint32
	exitOnce         sync.Once
	iconAdded        bool
}

var (
	activeTrayMu sync.Mutex
	activeTray   *trayState
)

func copyUTF16Fixed(dst []uint16, s string) {
	if len(dst) == 0 {
		return
	}
	u, err := windows.UTF16FromString(s)
	if err != nil {
		dst[0] = 0
		return
	}
	// Ensure room for trailing NUL terminator.
	n := len(dst) - 1
	if len(u)-1 < n {
		n = len(u) - 1
	}
	copy(dst[:n], u[:n])
	dst[n] = 0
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

// OpenBrowser opens an http:// or https:// URL in the default Windows browser via ShellExecuteW.
func OpenBrowser(rawURL string) error {
	if err := validateBrowserURL(rawURL); err != nil {
		return err
	}
	verb, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	target, err := windows.UTF16PtrFromString(strings.TrimSpace(rawURL))
	if err != nil {
		return err
	}
	r, _, callErr := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(target)),
		0,
		0,
		swShowNormal,
	)
	if r <= 32 {
		return fmt.Errorf("ShellExecuteW 失敗 (code=%d): %v", r, callErr)
	}
	return nil
}

// RequestTrayQuit signals a running tray loop to close cleanly.
func RequestTrayQuit() {
	activeTrayMu.Lock()
	st := activeTray
	var hwnd uintptr
	if st != nil {
		hwnd = st.hwnd
	}
	activeTrayMu.Unlock()
	if hwnd != 0 {
		_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
	}
}

func (st *trayState) addIcon() bool {
	ret, _, _ := procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&st.nid)))
	st.iconAdded = ret != 0
	return st.iconAdded
}

func (st *trayState) removeIcon() {
	if st.iconAdded {
		_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&st.nid)))
		st.iconAdded = false
	}
}

func (st *trayState) invokeExit() {
	st.exitOnce.Do(func() {
		if st.opts.OnExit != nil {
			st.opts.OnExit()
		}
	})
}

func showStatusDialog(hwnd uintptr, opts TrayOptions) {
	text := "系統運作中"
	if opts.StatusFunc != nil {
		if s := strings.TrimSpace(opts.StatusFunc()); s != "" {
			text = s
		}
	}
	title := opts.Title
	if strings.TrimSpace(title) == "" {
		title = defaultTrayTitle
	}
	title = title + " - 執行狀態"
	textPtr, _ := windows.UTF16PtrFromString(text)
	titlePtr, _ := windows.UTF16PtrFromString(title)
	_, _, _ = procMessageBoxW.Call(
		hwnd,
		uintptr(unsafe.Pointer(textPtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		mbOK|mbIconInformation,
	)
}

func showContextMenu(st *trayState) {
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer func() {
		_, _, _ = procDestroyMenu.Call(hMenu)
	}()

	openLabel, _ := windows.UTF16PtrFromString("開啟管理介面")
	statusLabel, _ := windows.UTF16PtrFromString("檢視執行狀態")
	exitLabel, _ := windows.UTF16PtrFromString("安全關閉")

	_, _, _ = procAppendMenuW.Call(hMenu, mfString, menuIDOpen, uintptr(unsafe.Pointer(openLabel)))
	_, _, _ = procAppendMenuW.Call(hMenu, mfString, menuIDStatus, uintptr(unsafe.Pointer(statusLabel)))
	_, _, _ = procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
	_, _, _ = procAppendMenuW.Call(hMenu, mfString, menuIDExit, uintptr(unsafe.Pointer(exitLabel)))

	var pt point
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(st.hwnd)

	cmd, _, _ := procTrackPopupMenu.Call(
		hMenu,
		tpmReturnCmd|tpmNoNotify|tpmRightButton,
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		st.hwnd,
		0,
	)
	_, _, _ = procPostMessageW.Call(st.hwnd, wmNull, 0, 0)

	switch cmd {
	case menuIDOpen:
		_ = OpenBrowser(st.opts.WebURL)
	case menuIDStatus:
		showStatusDialog(st.hwnd, st.opts)
	case menuIDExit:
		st.removeIcon()
		st.invokeExit()
		_, _, _ = procDestroyWindow.Call(st.hwnd)
	}
}

func trayWndProc(hwnd uintptr, uMsg uint32, wParam, lParam uintptr) uintptr {
	activeTrayMu.Lock()
	st := activeTray
	activeTrayMu.Unlock()

	if st != nil && st.wmTaskbarCreated != 0 && uMsg == st.wmTaskbarCreated {
		st.addIcon()
		return 0
	}

	switch uMsg {
	case wmTrayCallback:
		if st == nil {
			return 0
		}
		switch uint32(lParam & 0xFFFF) {
		case wmLButtonDblClk:
			_ = OpenBrowser(st.opts.WebURL)
		case wmRButtonUp:
			showContextMenu(st)
		}
		return 0
	case wmClose:
		if st != nil {
			st.removeIcon()
		}
		_, _, _ = procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		if st != nil {
			st.removeIcon()
		}
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}

	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(uMsg), wParam, lParam)
	return ret
}

// RunTray hides the console window, registers a Win32 system tray icon, and runs the message loop
// until the user selects "安全關閉" or RequestTrayQuit is invoked.
func RunTray(opts TrayOptions) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if strings.TrimSpace(opts.Title) == "" {
		opts.Title = defaultTrayTitle
	}

	// Detach console window so double-clicking syslog-guard.exe leaves only the tray icon.
	_, _, _ = procFreeConsole.Call()

	hInstance, _, _ := procGetModuleHandleW.Call(0)

	className, err := windows.UTF16PtrFromString("SyslogGuardTrayWindowClass")
	if err != nil {
		return err
	}

	hIcon, _, _ := procLoadIconW.Call(hInstance, uintptr(1))
	if hIcon == 0 {
		hIcon, _, _ = procLoadIconW.Call(0, uintptr(idiShield))
	}

	wc := wndClassExW{
		CbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		LpfnWndProc:   syscall.NewCallback(trayWndProc),
		HInstance:     hInstance,
		HIcon:         hIcon,
		HIconSm:       hIcon,
		LpszClassName: className,
	}

	atom, _, callErr := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	if atom == 0 {
		return fmt.Errorf("RegisterClassExW 失敗: %v", callErr)
	}
	defer func() {
		_, _, _ = procUnregisterClassW.Call(uintptr(unsafe.Pointer(className)), hInstance)
	}()

	winTitle, err := windows.UTF16PtrFromString(opts.Title)
	if err != nil {
		return err
	}

	hwnd, _, callErr := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(winTitle)),
		0,
		0, 0, 0, 0,
		0,
		0,
		hInstance,
		0,
	)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowExW 失敗: %v", callErr)
	}

	taskbarMsgName, _ := windows.UTF16PtrFromString("TaskbarCreated")
	wmTaskbarCreated, _, _ := procRegisterWindowMsgW.Call(uintptr(unsafe.Pointer(taskbarMsgName)))

	st := &trayState{
		opts:             opts,
		hwnd:             hwnd,
		wmTaskbarCreated: uint32(wmTaskbarCreated),
	}
	st.nid = notifyIconDataW{
		CbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		HWnd:             hwnd,
		UID:              1,
		UFlags:           nifMessage | nifIcon | nifTip,
		UCallbackMessage: wmTrayCallback,
		HIcon:            hIcon,
	}
	copyUTF16Fixed(st.nid.SzTip[:], opts.Title)

	activeTrayMu.Lock()
	activeTray = st
	activeTrayMu.Unlock()
	defer func() {
		st.removeIcon()
		activeTrayMu.Lock()
		if activeTray == st {
			activeTray = nil
		}
		activeTrayMu.Unlock()
	}()

	if !st.addIcon() {
		_, _, _ = procDestroyWindow.Call(hwnd)
		return errors.New("Shell_NotifyIconW (NIM_ADD) 失敗：無法建立系統列圖示")
	}

	var m msg
	for {
		ret, _, err := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		switch int32(ret) {
		case -1:
			return fmt.Errorf("GetMessageW 失敗: %v", err)
		case 0:
			return nil
		default:
			_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}
	}
}
