//go:build windows

package platform

import (
	"runtime"
	"testing"
	"unsafe"
)

func TestWindowsTrayStructs(t *testing.T) {
	if runtime.GOARCH == "amd64" {
		var nid notifyIconDataW
		if got := unsafe.Sizeof(nid); got != 976 {
			t.Fatalf("expected NOTIFYICONDATAW size 976 on windows/amd64, got %d", got)
		}
	}

	var tip [8]uint16
	copyUTF16Fixed(tip[:], "SyslogGuard 日誌守衛")
	if tip[len(tip)-1] != 0 {
		t.Fatal("expected NUL-terminated truncated UTF-16 buffer")
	}
}
