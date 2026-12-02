# Addition web UI

The page `addition ui` serves. React + Vite + TypeScript; it talks only to the binary's `/api/v1` and its SSE stream.

```bash
npm ci --ignore-scripts   # Node ^22.22.2 (CI pins 22.22.2)
npm test             # vitest against a fake API
npm run build        # writes ../internal/uiserver/dist/app, which the Go binary embeds
npm run dev          # with `addition ui --port 8787` running; open its login link on the dev server's port
```

**How the build reaches the binary.** `internal/uiserver` embeds `dist/` with `go:embed`; `dist/app` is git-ignored.
`go generate ./internal/uiserver` runs the two npm steps above. CI builds and tests the UI and checks that the
snapshot release binary carries it; the release workflow builds it before goreleaser. A Go build without it (plain
`go build`, `go test ./...`) still works and serves a stub page that says how to build it.
