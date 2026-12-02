package uiserver

import (
	"crypto/hmac"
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
// browser launcher's arguments, where other users' `ps` can see it. Its name is
// ui-login-<expiry>-<nonce hash>-<tag>.html: the expiry and nonce hash say when to remove it, and the tag, a MAC
// under the launch's secret, proves which launch wrote it, so no other file is ever removed.
const (
	loginPagePrefix = "ui-login-"
	loginPageSuffix = ".html"
)

type loginPageName struct {
	expiry    string
	nonceHash string
	tag       string
}

func newLoginPageName(secret, nonce []byte, expires time.Time) loginPageName {
	sum := sha256.Sum256(nonce)
	n := loginPageName{expiry: strconv.FormatInt(expires.Unix(), 10), nonceHash: hex.EncodeToString(sum[:16])}
	n.tag = n.expectedTag(secret)
	return n
}

func (n loginPageName) expectedTag(secret []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("addition-ui-login-page\x00" + n.expiry + "-" + n.nonceHash))
	return hex.EncodeToString(mac.Sum(nil)[:8])
}

func (n loginPageName) String() string {
	return loginPagePrefix + n.expiry + "-" + n.nonceHash + "-" + n.tag + loginPageSuffix
}

// parseLoginPageName reads a page's name; ok is false for any other file.
func parseLoginPageName(name string) (loginPageName, bool) {
	if !strings.HasPrefix(name, loginPagePrefix) || !strings.HasSuffix(name, loginPageSuffix) {
		return loginPageName{}, false
	}
	parts := strings.Split(strings.TrimSuffix(strings.TrimPrefix(name, loginPagePrefix), loginPageSuffix), "-")
	if len(parts) != 3 {
		return loginPageName{}, false
	}
	return loginPageName{expiry: parts[0], nonceHash: parts[1], tag: parts[2]}, true
}

func (n loginPageName) writtenWith(secret []byte) bool {
	return hmac.Equal([]byte(n.tag), []byte(n.expectedTag(secret)))
}

func (n loginPageName) expiredBy(now time.Time) bool {
	unix, err := strconv.ParseInt(n.expiry, 10, 64)
	return err == nil && !now.Before(time.Unix(unix, 0))
}

func writeLoginPage(home string, secret []byte, c loginCode, link string) (string, error) {
	path := filepath.Join(home, newLoginPageName(secret, c.nonce, c.expires).String())
	quoted := html.EscapeString(link)
	page := `<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=` + quoted + `">` +
		`<title>Addition</title><p><a href="` + quoted + `">Open Addition</a></p>`
	return path, writePrivateFile(path, []byte(page))
}

// removeLoginPage deletes the page this launch wrote for a spent code.
func removeLoginPage(home string, secret, nonce []byte) {
	sum := sha256.Sum256(nonce)
	removeLoginPages(home, secret, func(n loginPageName) bool { return n.nonceHash == hex.EncodeToString(sum[:16]) })
}

// sweepLoginPages deletes this launch's pages whose codes expired by now; a zero now deletes them all.
func sweepLoginPages(home string, secret []byte, now time.Time) {
	removeLoginPages(home, secret, func(n loginPageName) bool { return now.IsZero() || n.expiredBy(now) })
}

func removeLoginPages(home string, secret []byte, match func(loginPageName) bool) {
	if home == "" {
		return
	}
	entries, _ := os.ReadDir(home)
	for _, e := range entries {
		n, ok := parseLoginPageName(e.Name())
		if ok && e.Type().IsRegular() && n.writtenWith(secret) && match(n) {
			_ = os.Remove(filepath.Join(home, e.Name()))
		}
	}
}
