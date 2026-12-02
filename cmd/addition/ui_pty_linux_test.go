//go:build linux

package main

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

const testMasterKey = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

var ttyLink = regexp.MustCompile(`http://127\.0\.0\.1:\d+/login\?code=[A-Za-z0-9_-]+`)

// TestUIShowsItsLinkOnARealTerminalOnly runs addition ui under a pty made by script(1): the link appears on the
// terminal, stdout stays empty, the browser launcher is handed a page file, and without a terminal it is refused.
func TestUIShowsItsLinkOnARealTerminalOnly(t *testing.T) {
	scriptPath, err := exec.LookPath("script")
	if err != nil {
		t.Skip("script(1) is not installed")
	}
	dir := privateDir(t)
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	opened := filepath.Join(dir, "opened")
	// The fake opener records its arguments, then says so on the terminal, where the test waits for it.
	fakeOpener := "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '" + opened + "'\necho browser-opened > /dev/tty\n"
	if err := os.WriteFile(filepath.Join(bin, "xdg-open"), []byte(fakeOpener), 0o700); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(dir, "addition")
	env := []string{
		runMainEnv + "=1", "PATH=" + bin, "SHELL=/bin/sh", "HOME=" + privateDir(t),
		"ADDITION_HOME=" + home, "ADDITION_MASTER_KEY=" + testMasterKey,
	}
	initCmd := exec.Command(os.Args[0], "init")
	initCmd.Env = env
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}

	refused := exec.Command(os.Args[0], "ui")
	refused.Env = env
	var refusedOut strings.Builder
	refused.Stdout = &refusedOut
	err = refused.Run()
	if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 6 || refusedOut.Len() != 0 {
		t.Fatalf("ui without a terminal: %v, stdout %q; want exit 6 and no output", err, refusedOut.String())
	}

	stdoutFile := filepath.Join(dir, "stdout")
	cmd := exec.Command(scriptPath, "-qec", "exec '"+os.Args[0]+"' ui > '"+stdoutFile+"'", "/dev/null")
	cmd.Env = env
	terminal, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill() }()
	linkSeen := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(terminal)
		var link string
		for scanner.Scan() {
			if found := ttyLink.FindString(scanner.Text()); found != "" {
				link = found
			}
			if link != "" && strings.Contains(scanner.Text(), "browser-opened") {
				linkSeen <- link
				break
			}
		}
		_, _ = io.Copy(io.Discard, terminal)
	}()
	var link string
	select {
	case link = <-linkSeen:
	case <-time.After(30 * time.Second):
		t.Fatal("no link on the terminal, or the browser was never opened")
	}

	var info struct {
		PID int `json:"pid"`
	}
	data, err := os.ReadFile(filepath.Join(home, "ui.json"))
	if err != nil || json.Unmarshal(data, &info) != nil || info.PID == 0 {
		t.Fatalf("ui.json = %s (%v)", data, err)
	}
	if err := syscall.Kill(info.PID, syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("addition ui under a pty ended with %v", err)
	}

	if out, _ := os.ReadFile(stdoutFile); len(out) != 0 {
		t.Errorf("stdout = %q, want nothing", out)
	}
	launched, _ := os.ReadFile(opened)
	page := strings.TrimSpace(string(launched))
	if page == "" || strings.Contains(page, "code") || filepath.Dir(page) != home {
		t.Errorf("the browser launcher got %q, want only a login page in the data dir", launched)
	}
	if strings.Contains(string(launched), link[strings.Index(link, "=")+1:]) {
		t.Error("the terminal's code reached the browser launcher's arguments")
	}
}
