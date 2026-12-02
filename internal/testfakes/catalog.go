// Package testfakes holds the fake provider servers and catalog rewrites that tests in several packages share.
// Only tests import it.
package testfakes

import (
	"bytes"
	"fmt"
	"io/fs"
	"strings"
	"testing/fstest"
)

// Google's real endpoints, which GoogleCatalog points at a fake.
const (
	googleAuthorize = "https://accounts.google.com/o/oauth2/v2/auth"
	googleToken     = "https://oauth2.googleapis.com/token"
	googleRevoke    = "https://oauth2.googleapis.com/revoke"
	googleUserinfo  = "https://openidconnect.googleapis.com/v1/userinfo"
	// identityHostLine is the allowed_hosts entry that providers following Google's identity endpoint carry.
	identityHostLine = "    - \"openidconnect.googleapis.com\""
)

// GoogleCatalog is src with Google's endpoints pointed at fakeURL (http://host:port), and the fake's host
// allowed on every provider that lists Google's identity host, as the identity URL requires.
func GoogleCatalog(src fs.FS, fakeURL string) (fs.FS, error) {
	host := strings.TrimPrefix(fakeURL, "http://")
	return rewrite(src, func(path string, data []byte) []byte {
		if path == "providers/google.yaml" {
			data = bytes.ReplaceAll(data, []byte(googleAuthorize), []byte(fakeURL+"/authorize"))
			data = bytes.ReplaceAll(data, []byte(googleToken), []byte(fakeURL+"/token"))
			data = bytes.ReplaceAll(data, []byte(googleRevoke), []byte(fakeURL+"/revoke"))
			data = bytes.ReplaceAll(data, []byte(googleUserinfo), []byte(fakeURL+"/userinfo"))
		}
		if strings.HasPrefix(path, "providers/") {
			data = AllowHost(data, host)
		}
		return data
	})
}

// AllowHost lists host in a provider's allowed_hosts, if it has Google's identity host to follow.
func AllowHost(data []byte, host string) []byte {
	return bytes.Replace(data, []byte(identityHostLine), []byte(identityHostLine+"\n    - \""+host+"\""), 1)
}

// WithProvider is src with providers/<id>.yaml added or replaced.
func WithProvider(src fs.FS, id, body string) (fs.FS, error) {
	out, err := rewrite(src, func(_ string, data []byte) []byte { return data })
	if err != nil {
		return nil, err
	}
	out["providers/"+id+".yaml"] = &fstest.MapFile{Data: []byte(body)}
	return out, nil
}

func rewrite(src fs.FS, edit func(path string, data []byte) []byte) (fstest.MapFS, error) {
	out := fstest.MapFS{}
	err := fs.WalkDir(src, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(src, path)
		if err != nil {
			return err
		}
		out[path] = &fstest.MapFile{Data: edit(path, data)}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("copy the catalog: %w", err)
	}
	return out, nil
}
