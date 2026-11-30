//go:build windows

package main

import (
	"os/exec"
	"syscall"
)

// hideConsole: the commands the window runs open no console window of their own.
func hideConsole(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
}
