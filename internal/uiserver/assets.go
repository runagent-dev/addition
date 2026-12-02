package uiserver

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// The web app is built from ui/ into dist/app, which git ignores; releases build it first (see ui/README.md).
//
//go:generate npm --prefix ../../ui ci --ignore-scripts
//go:generate npm --prefix ../../ui run build
//go:embed all:dist
var dist embed.FS

func embeddedApp() fs.FS {
	app, err := fs.Sub(dist, "dist/app")
	if err != nil {
		panic(err)
	}
	return app
}

// appHandler serves the built app; any path that is not a file gets index.html so the app can route it.
// Without a build it serves a page that says how to make one.
func appHandler(assets fs.FS) http.Handler {
	index, err := fs.ReadFile(assets, "index.html")
	if err != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeHTML(w, http.StatusOK, []byte(stubPage))
		})
	}
	files := http.FileServerFS(assets)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if info, err := fs.Stat(assets, name); err == nil && !info.IsDir() && name != "index.html" {
			if strings.HasPrefix(name, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			files.ServeHTTP(w, r)
			return
		}
		if path.Ext(name) != "" {
			writeAPIError(w, http.StatusNotFound, "not-found", "no such file")
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		writeHTML(w, http.StatusOK, index)
	})
}

func writeHTML(w http.ResponseWriter, status int, page []byte) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(page)
}

const stubPage = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">` +
	`<title>Addition</title><h1>addition ui</h1>` +
	`<p>This binary was built without the web app. Build it with <code>go generate ./internal/uiserver</code> ` +
	`(needs Node and npm), then rebuild addition. The JSON API under <code>/api/v1</code> works without it.</p>`
