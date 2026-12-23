//go:build windows

package main

import (
	"os"

	"golang.org/x/sys/windows"
)

func disableWindowsStdinEcho() (func(), bool) {
	handle := windows.Handle(os.Stdin.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(handle, &mode); err != nil {
		return nil, false
	}
	newMode := mode &^ windows.ENABLE_ECHO_INPUT
	if err := windows.SetConsoleMode(handle, newMode); err != nil {
		return nil, false
	}
	return func() {
		_ = windows.SetConsoleMode(handle, mode)
	}, true
}
