package uiserver

import (
	"crypto/sha256"
	"encoding/hex"
	"html"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// A login page is a private file that sends the browser on to a login link, so the code never appears in the
// browser launcher's arguments, where other users' `ps` can see it. Its name holds its expiry and a hash of the
// code's nonce: enough to remove it once the code is spent or expired, nothing that logs in.
const loginPagePrefix = "ui-login-"

func loginPageName(home string, nonce []byte, expires time.Time) string {
	sum := sha256.Sum256(nonce)
	return filepath.Join(home, loginPagePrefix+strconv.FormatInt(expires.Unix(), 10)+"-"+hex.EncodeToString(sum[:16])+".html")
}

func writeLoginPage(home string, c loginCode, link string) (string, error) {
	name := loginPageName(home, c.nonce, c.expires)
	quoted := html.EscapeString(link)
	page := `<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=` + quoted + `">` +
		`<title>Addition</title><p><a href="` + quoted + `">Open Addition</a></p>`
	return name, writePrivateFile(name, []byte(page))
}

// removeLoginPage deletes the page of a spent code, whichever page has its nonce.
func removeLoginPage(home string, nonce []byte) {
	sum := sha256.Sum256(nonce)
	suffix := "-" + hex.EncodeToString(sum[:16]) + ".html"
	for _, name := range loginPages(home) {
		if strings.HasSuffix(name, suffix) {
			_ = os.Remove(filepath.Join(home, name))
		}
	}
}

// sweepLoginPages deletes the pages whose codes expired by now; a zero now deletes them all.
func sweepLoginPages(home string, now time.Time) {
	for _, name := range loginPages(home) {
		expiry, _, _ := strings.Cut(strings.TrimPrefix(name, loginPagePrefix), "-")
		unix, err := strconv.ParseInt(expiry, 10, 64)
		if now.IsZero() || err != nil || !now.Before(time.Unix(unix, 0)) {
			_ = os.Remove(filepath.Join(home, name))
		}
	}
}

// loginPages lists the names of the login pages in home.
func loginPages(home string) []string {
	if home == "" {
		return nil
	}
	entries, _ := os.ReadDir(home)
	var names []string
	for _, e := range entries {
		if name := e.Name(); e.Type().IsRegular() && strings.HasPrefix(name, loginPagePrefix) && strings.HasSuffix(name, ".html") {
			names = append(names, name)
		}
	}
	return names
}
