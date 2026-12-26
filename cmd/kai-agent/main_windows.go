package main

import (
	"context"
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

//go:embed check_windows.ps1
var script string

func main() {
	// Existing scheduled tasks may still pass the old command during an upgrade.
	if len(os.Args) != 2 || (os.Args[1] != "recover" && os.Args[1] != "check") {
		fmt.Fprintln(os.Stderr, "usage: kai-agent.exe check (existing home-kai WireGuard tunnel)")
		os.Exit(2)
	}
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		panic(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(dir, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
