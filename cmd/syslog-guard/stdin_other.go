//go:build !windows

package main

func disableWindowsStdinEcho() (func(), bool) {
	return nil, false
}
