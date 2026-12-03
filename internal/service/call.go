package service

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"

	"slices"
	"strings"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/oauth"
	"github.com/runagent-dev/addition/internal/proxy"
	"github.com/runagent-dev/addition/internal/vault"
)

// MaxErrorBody caps the upstream body a failed call passes on.
const MaxErrorBody = 1 << 20

const sniffLength = 512

// CallOptions describe one `addition call`. Body, when set, supplies the request body; Status, when set, gets
// the upstream status as soon as the response arrives, before any body byte; Notices receives JSON notices such as a failed audit write.
type CallOptions struct {
	App     string
	Account string
	Method  string
	Path    string
	Query   []string
	Headers []string
	Body    BodySource
	Output  string
	Force   bool
	Status  func(status int)
	Notices io.Writer
	// Reply, when set, keeps the response for showing; nothing is then written to Call's writer.
	Reply *Reply
	// Connection, when set, is the connection a person confirmed; the call is refused if the account names another.
	Connection string
	// Grant, when set, makes the call for a broker client; Forward then holds its response for sealing.
	Grant   *Grant
	Forward *Forward
	// Caller, when set, is who the call log records instead of whoever Deps.Caller sees.
	Caller *Caller
}

// BodySource yields the request body, at most limit bytes; the service never reads stdin or local files itself.
type BodySource func(ctx context.Context, limit int64) ([]byte, error)

// callRequest is everything about a call that can be checked before the vault is opened.
type callRequest struct {
	method string
	header http.Header
	body   []byte
	out    bodySink
	caller *Caller
	grant  *Grant
}

// bodySink takes a 2xx body instead of the writer: the -o file, or a broker's hold for its client's.
type bodySink interface {
	save(ctx context.Context, resp *proxy.Response, guard *proxy.EchoGuard) (*SavedFile, error)
	discard()
}

func (r callRequest) discard() {
	if r.out != nil {
		r.out.discard()
	}
}

// prepareCall checks the request before the vault is opened. On failure it returns what it had read, for the call log.
func (s *Service) prepareCall(ctx context.Context, f CallOptions) (callRequest, error) {
	req := callRequest{caller: f.Caller, grant: f.Grant}
	method, err := proxy.ParseMethod(f.Method)
	if err != nil {
		return req, callRequestError(err)
	}
	req.method = method
	header, err := proxy.ParseHeaders(f.Headers)
	if err != nil {
		return req, callRequestError(err)
	}
	if header.Get("User-Agent") == "" {
		header.Set("User-Agent", s.userAgent())
	}
	req.header = header
	if f.Body != nil {
		body, err := f.Body(ctx, s.d.MaxRequestBody)
		if err != nil {
			return req, err
		}
		if req.body, err = capBody(body, s.d.MaxRequestBody); err != nil {
			return req, err
		}
	}
	if f.Output != "" {
		if !s.d.LocalFiles {
			return req, &Error{Code: "bad-output", Exit: ExitUsage, Message: "this caller cannot write responses to local files"}
		}
		out, err := openOutputFile(f.Output, f.Force, s.d.LinkInDirectory)
		if err != nil {
			return req, err
		}
		req.out = out
	}
	if f.Forward != nil && f.Forward.Save {
		req.out = f.Forward
	}
	return req, nil
}

// refuseUnsent records a call refused before its app and account were resolved, with whatever of them resolves.
// With no vault to open there is nowhere to record it.
func (s *Service) refuseUnsent(ctx context.Context, f CallOptions, req callRequest, err error) {
	failure, typed := errors.AsType[*Error](err)
	if !typed || failure.Code == "interrupted" {
		return
	}
	a, openErr := s.openAccountSession(ctx)
	if openErr != nil {
		return
	}
	defer a.store.Close()
	var acct vault.Account
	provider, appErr := a.appFor(ctx, f)
	if appErr != nil {
		provider = nil
	} else if found, accountErr := a.accountFor(ctx, provider, f); accountErr == nil {
		acct = found
	}
	s.newCallLog(ctx, a, provider, acct, req, f.Notices).refuse(ctx, a.catalog, nil, f.Path, failure)
}

// AppRequired reports a call that starts with a method, so names no app. The message is fixed:
// it never repeats an argument, which may hold a secret.
func (s *Service) AppRequired(ctx context.Context) error {
	return &Error{Code: "app-required", Exit: ExitUsage, Message: "call needs the app first: `addition call <app> <METHOD> <path>`; " +
		s.connectedAppsHint(ctx)}
}

// connectedAppsHint names the apps with an account, or says none is connected, for a usage message.
func (s *Service) connectedAppsHint(ctx context.Context) string {
	none := "no app is connected yet; run `addition connect <app> --as <alias>`"
	a, err := s.openAccountSession(ctx)
	if err != nil {
		return none
	}
	defer a.store.Close()
	accts, err := a.store.ListAccounts(ctx, "")
	if err != nil {
		return none
	}
	var apps []string
	for _, acct := range accts {
		if a.catalog.Connectable(acct.Provider) && !slices.Contains(apps, acct.Provider) {
			apps = append(apps, acct.Provider)
		}
	}
	if len(apps) == 0 {
		return none
	}
	return "connected apps: " + strings.Join(apps, ", ")
}

// Call sends one authenticated request and writes a 2xx text body, or any failure body, to w. With
// Output set the body goes to that file instead, and the result describes it.
func (s *Service) Call(ctx context.Context, f CallOptions, w io.Writer) (*SavedFile, error) {
	req, err := s.prepareCall(ctx, f)
	defer req.discard()
	if f.Forward != nil {
		w = &f.Forward.stdout
	}
	if err != nil {
		s.refuseUnsent(ctx, f, req, err)
		return nil, err
	}
	a, err := s.openAccountSession(ctx)
	if err != nil {
		return nil, err
	}
	defer a.store.Close()
	provider, err := a.appFor(ctx, f)
	if err != nil {
		s.refuseUnsent(ctx, f, req, err)
		return nil, err
	}
	acct, err := a.accountFor(ctx, provider, f)
	if err != nil {
		s.refuseUnsent(ctx, f, req, err)
		return nil, err
	}
	calls := s.newCallLog(ctx, a, provider, acct, req, f.Notices)
	target, err := proxy.ResolveURL(provider.API, f.Path, f.Query)
	if err == nil {
		calls.aimAt(a.catalog, target)
		err = proxy.CheckTarget(provider.API, target, s.d.LoopbackProviders)
	}
	var refusal *Error
	switch {
	case err != nil:
		refusal = requestFailure(err)
	case f.Grant != nil && reachesOAuthEndpoint(provider, target):
		refusal = &Error{Code: "path-not-allowed", Exit: ExitUsage,
			Message: "a broker client may not call the provider's own OAuth endpoints"}
	case f.Connection != "" && f.Connection != acct.ConnectionID:
		refusal = connectionChanged(acct)
	}
	if refusal != nil {
		calls.refuse(ctx, a.catalog, target, f.Path, refusal)
		return nil, refusal
	}

	tokens := &proxy.TokenManager{Store: a.store, Client: s.d.HTTPClient, Provider: provider, Account: acct,
		Connection: f.Connection, Now: s.now}
	if f.Grant != nil {
		tokens.Permit = f.Grant.permitExchange
	}
	calls.obtained = tokens.Obtained
	token, err := tokens.Access(ctx)
	if err != nil {
		failure := callFailure(acct, provider, err)
		if failure.Code != "interrupted" {
			calls.refuse(ctx, a.catalog, target, f.Path, failure)
		}
		return nil, failure
	}
	if err := calls.start(ctx, target, token); err != nil {
		if typed, ok := errors.AsType[*Error](err); ok && typed.Code == remoteDenied().Code {
			calls.refuse(ctx, a.catalog, target, f.Path, typed)
		}
		return nil, err
	}
	engine := &proxy.Engine{
		Client: s.d.HTTPClient, API: provider.API, AuthMethod: tokens.AuthMethod(), AllowCleartext: s.d.LoopbackProviders,
		Renewer: tokens, Now: s.now, Sleep: s.d.Sleep,
	}
	if f.Grant != nil {
		f.Grant.watch(s, a.store, engine, tokens)
	}
	resp, err := engine.Do(ctx, proxy.Request{Method: req.method, URL: target, Header: req.header, Body: req.body}, token)
	attempted, sent := errors.AsType[*proxy.Attempted](err)
	if f.Reply != nil {
		f.Reply.Sent = err == nil || sent
	}
	if err != nil {
		failure := callFailure(acct, provider, err)
		if sent && answered(attempted.Attempts) {
			calls.finishUnread(ctx, attempted.Status, attempted.Attempts, failure)
			if f.Reply != nil {
				calls.showUnread(ctx, f.Reply, target, attempted.Status)
			}
			s.recordCall(ctx, f.Notices, a.store, acct, req.method, attempted.Status)
		} else if sent {
			calls.fail(ctx, failure, attempted.Status, attempted.Attempts)
			s.recordCall(ctx, f.Notices, a.store, acct, req.method, attempted.Status)
		} else {
			calls.fail(ctx, failure, 0, nil)
		}
		return nil, failure
	}
	defer resp.Body.Close()
	if f.Status != nil {
		f.Status(resp.Status)
	}
	s.recordCall(ctx, f.Notices, a.store, acct, req.method, resp.Status)
	body := captureBody(resp, req.out != nil && resp.Status >= 200 && resp.Status <= 299)
	resp.Body = body
	var saved *SavedFile
	if f.Reply != nil {
		err = f.Reply.receive(ctx, req.method, resp)
	} else {
		saved, err = deliver(ctx, w, req.method, resp, req.out)
	}
	failure := sealCallError(ctx, err)
	if f.Grant != nil {
		failure = calls.withholdSecrets(ctx, f.Forward, failure)
	}
	calls.finish(ctx, resp, body, failure)
	if f.Reply != nil {
		calls.show(ctx, f.Reply, target, resp, body, failure)
	}
	if failure != nil {
		return saved, failure
	}
	return saved, nil
}

func connectionChanged(acct vault.Account) *Error {
	return &Error{Code: "account-changed", Exit: ExitUsage, Message: fmt.Sprintf(
		"%s:%s no longer names the connection that was confirmed; nothing was sent, so review the call again", acct.Provider, acct.Alias)}
}

// Connected is the connection an alias names now, and who the account of it is.
type Connected struct {
	ID       string
	Identity string
}

// Connection is the one a call to app with alias would use now.
func (s *Service) Connection(ctx context.Context, app, alias string) (Connected, error) {
	open := s.openAccountSession
	if s.d.ReadOnly {
		open = s.openReadingSession
	}
	a, err := open(ctx)
	if err != nil {
		return Connected{}, err
	}
	defer a.store.Close()
	provider, err := a.app(ctx, app, alias)
	if err != nil {
		return Connected{}, err
	}
	acct, err := a.callAccount(ctx, provider, alias)
	return Connected{ID: acct.ConnectionID, Identity: acct.Identity}, err
}

// answered reports a call whose last attempt got a response, such as a 401 that could not be renewed or a
// 429 whose wait was interrupted: it is logged as finished with that status.
func answered(attempts []int) bool { return len(attempts) > 0 && attempts[len(attempts)-1] != 0 }

// sealCallError lets only addition's own errors out of a call whose request was sent, so no Go or upstream error text can reach the user.
func sealCallError(ctx context.Context, err error) *Error {
	if err == nil {
		return nil
	}
	if typed, ok := errors.AsType[*Error](err); ok {
		return typed
	}
	if ctx.Err() != nil {
		return interrupted()
	}
	return networkFailure()
}

// recordCall audits a request that was sent, within AuditTimeout. The call already happened, so it ignores
// cancellation of the command, and a failed write is a notice, not an error.
func (s *Service) recordCall(ctx context.Context, notices io.Writer, st *vault.Store, acct vault.Account, method string, status int) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.d.AuditTimeout)
	defer cancel()
	if err := st.AuditWithinDeadline(ctx, vault.CallEvent{AccountID: acct.ID, Method: method, Status: status}); err != nil && notices != nil {
		_ = writeJSON(notices, map[string]string{"notice": "audit-failed"})
	}
}

func callRequestError(err error) error {
	return requestFailure(err)
}

func requestFailure(err error) *Error {
	if reqErr, ok := errors.AsType[*proxy.RequestError](err); ok {
		return &Error{Code: reqErr.Code, Message: reqErr.Message, Exit: ExitUsage}
	}
	return &Error{Code: "internal", Message: "the request could not be prepared", Exit: ExitInternal}
}

// callFailure maps token and transport failures to exit codes. Every message is addition's own.
func callFailure(acct vault.Account, provider *catalog.Provider, err error) *Error {
	if typed, ok := errors.AsType[*Error](err); ok {
		return typed
	}
	var refused *oauth.ProviderError
	var tokenNet *oauth.NetworkError
	var apiNet *proxy.NetworkError
	switch {
	case errors.Is(err, context.Canceled):
		return interrupted()
	case errors.Is(err, proxy.ErrTokenRejected):
		return &Error{Code: "needs-reauth", Exit: ExitNeedsConnect, Message: fmt.Sprintf(
			"the provider rejected the token of %s:%s; create a new one and run `%s`", acct.Provider, acct.Alias, reconnectCommand(provider, acct, vault.KindAPIKey))}
	case errors.Is(err, proxy.ErrClientChanged):
		return &Error{Code: "client-changed", Exit: ExitNeedsConnect, Message: fmt.Sprintf(
			"%s:%s was connected with a %s OAuth client that has since been replaced, so it is not refreshed with the new one; run `%s`",
			acct.Provider, acct.Alias, provider.IdentityRoot, reconnectCommand(provider, acct, vault.KindOAuth2))}
	case errors.Is(err, proxy.ErrRefreshOwnedElsewhere):
		var elsewhere *proxy.OwnedElsewhere
		errors.As(err, &elsewhere)
		return refreshOwnedElsewhere(acct, elsewhere.Home)
	case errors.Is(err, proxy.ErrNeedsReauth), errors.Is(err, proxy.ErrNoRefreshToken):
		return &Error{Code: "needs-reauth", Exit: ExitNeedsConnect, Message: fmt.Sprintf(
			"%s:%s must be reconnected; run `%s`", acct.Provider, acct.Alias, reconnectCommand(provider, acct, vault.KindOAuth2))}
	case errors.Is(err, proxy.ErrAccountChanged):
		return &Error{Code: "account-changed", Exit: ExitUsage, Message: fmt.Sprintf(
			"the credential of %s:%s changed while the call was running; repeat the command", acct.Provider, acct.Alias)}
	case errors.Is(err, proxy.ErrNoCredential):
		return notConnected(accountRef{provider: acct.Provider, alias: acct.Alias})
	case errors.Is(err, proxy.ErrRevocationInProgress):
		return revocationInProgress(acct)
	case errors.Is(err, proxy.ErrNoOAuthClient):
		return &Error{Code: "no-oauth-client", Exit: ExitUsage, Message: fmt.Sprintf(
			"no OAuth client for %s; run `addition client add %s --file client_secret.json`", acct.Provider, provider.IdentityRoot)}
	case errors.As(err, &refused):
		return &Error{Code: "refresh-rejected", Message: refused.Error(), Exit: upstreamExit(refused.Status)}
	case errors.As(err, &tokenNet), errors.As(err, &apiNet):
		return &Error{Code: "network", Message: err.Error(), Exit: ExitUpstreamServer}
	}
	if reqErr, ok := errors.AsType[*proxy.RequestError](err); ok {
		return requestFailure(reqErr)
	}
	return vaultError(err)
}

func upstreamExit(status int) int {
	if status >= 500 {
		return ExitUpstreamServer
	}
	return ExitUpstreamClient
}

// app resolves the app a command names. An identity root is refused: as a legacy-account error
// when the vault still holds its account, else as not-an-app.
func (a *accountSession) app(ctx context.Context, name, alias string) (*catalog.Provider, error) {
	p, ok := lookupProvider(a.catalog, name)
	if !ok || a.catalog.Connectable(p.ID) {
		return ResolveApp(a.catalog, name)
	}
	stored, err := a.store.ListAccounts(ctx, p.ID)
	if err != nil {
		return nil, vaultError(err)
	}
	for _, acct := range stored {
		if alias == "" || acct.Alias == alias {
			return nil, legacyAccountError(a.catalog, acct)
		}
	}
	return nil, notAnApp(a.catalog, p)
}

// callAccount picks the app's account a call uses: the alias, else the app's default, else its only account.
// An alias another device's account also claims is refused until a person picks one.
func (a *accountSession) callAccount(ctx context.Context, app *catalog.Provider, alias string) (vault.Account, error) {
	acct, err := a.pickCallAccount(ctx, app, alias)
	if err != nil {
		return vault.Account{}, err
	}
	return acct, a.refuseConflict(ctx, acct)
}

func (a *accountSession) pickCallAccount(ctx context.Context, app *catalog.Provider, alias string) (vault.Account, error) {
	if alias != "" {
		acct, err := a.getAccount(ctx, app.ID, alias)
		if errors.Is(err, vault.ErrNotFound) {
			return vault.Account{}, notConnected(accountRef{provider: app.ID, alias: alias})
		}
		if err != nil {
			return vault.Account{}, vaultError(err)
		}
		return acct, nil
	}
	candidates, err := a.store.ListAccounts(ctx, app.ID)
	if err != nil {
		return vault.Account{}, vaultError(err)
	}
	if len(candidates) == 0 {
		return vault.Account{}, &Error{Code: "not-connected", Exit: ExitNeedsConnect,
			Message: fmt.Sprintf("no %s account is connected; run `addition connect %s --as <alias>`", app.ID, app.ID)}
	}
	if def, err := a.store.DefaultAccount(ctx, app.ID); err == nil {
		for _, acct := range candidates {
			if acct.Alias == def {
				return acct, nil
			}
		}
	} else if !errors.Is(err, vault.ErrNotFound) {
		return vault.Account{}, vaultError(err)
	}
	if len(candidates) == 1 {
		return candidates[0], nil
	}
	aliases := make([]string, len(candidates))
	for i, acct := range candidates {
		aliases[i] = acct.Alias
	}
	return vault.Account{}, &Error{Code: "account-required", Exit: ExitUsage, Message: fmt.Sprintf(
		"several %s accounts are connected (%s); pass -a <alias> or set a default with `addition accounts default %s:<alias>`",
		app.ID, strings.Join(aliases, ", "), app.ID)}
}

// ReadBody reads at most limit bytes of r in the background, so cancelling ctx ends the wait.
func ReadBody(ctx context.Context, r io.Reader, limit int64) ([]byte, error) {
	if r == nil {
		return nil, &Error{Code: "bad-data", Exit: ExitUsage, Message: "no request body to read"}
	}
	type read struct {
		data []byte
		err  error
	}
	done := make(chan read, 1)
	go func() {
		data, err := io.ReadAll(io.LimitReader(r, limit+1))
		done <- read{data, err}
	}()
	select {
	case got := <-done:
		if got.err != nil {
			return nil, &Error{Code: "bad-data", Exit: ExitUsage, Message: fmt.Sprintf("read the request body: %v", got.err)}
		}
		return capBody(got.data, limit)
	case <-ctx.Done():
		return nil, interrupted()
	}
}

func capBody(data []byte, limit int64) ([]byte, error) {
	if int64(len(data)) > limit {
		return nil, &Error{Code: "body-too-large", Exit: ExitUsage, Message: fmt.Sprintf("the request body is over %d bytes", limit)}
	}
	return data, nil
}

// deliver writes the final response: a success body to w or the -o file, anything else as an upstream failure.
// Everything derived from the response passes the echo guard, so an access token never leaves addition.
func deliver(ctx context.Context, w io.Writer, method string, resp *proxy.Response, out bodySink) (*SavedFile, error) {
	guard := proxy.NewEchoGuard(resp.Tokens)
	if mayHaveBody(method, resp.Status) && hasContentCoding(resp.Header) {
		return nil, unsupportedEncoding(resp.Status)
	}
	if resp.Status < 200 || resp.Status > 299 {
		return nil, deliverFailure(ctx, w, resp, guard)
	}
	if out != nil {
		return out.save(ctx, resp, guard)
	}
	body := bufio.NewReaderSize(guard.Reader(resp.Body), sniffLength)
	head, err := body.Peek(sniffLength)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
		return nil, readFailure(ctx, err)
	}
	if len(head) > 0 && !isTextual(resp.Header.Get("Content-Type"), head) {
		return nil, binaryResponse()
	}
	return nil, copyBody(ctx, w, body)
}

// deliverFailure prints the upstream body, capped, and reports only the status. A redirect's body is never read.
func deliverFailure(ctx context.Context, w io.Writer, resp *proxy.Response, guard *proxy.EchoGuard) error {
	if resp.Status < 300 || resp.Status > 399 {
		inspected := io.LimitReader(resp.Body, MaxErrorBody+int64(guard.Lookahead()))
		if err := copyBody(ctx, w, io.LimitReader(guard.Reader(inspected), MaxErrorBody)); err != nil {
			return err
		}
	}
	return &Error{Code: "upstream-error", Message: fmt.Sprintf("HTTP %d", resp.Status), Exit: upstreamExit(resp.Status)}
}

// bodyIsRead is false for a redirect, whose body is never read.
func bodyIsRead(status int) bool { return status < 300 || status > 399 }

// mayHaveBody is false where the response carries no body to inspect: HEAD, 204, 304 and redirects.
func mayHaveBody(method string, status int) bool {
	return method != http.MethodHead && status != http.StatusNoContent && status != http.StatusNotModified && bodyIsRead(status)
}

// hasContentCoding reports any coding on the body; the transport never decodes one.
func hasContentCoding(h http.Header) bool {
	for _, value := range h.Values("Content-Encoding") {
		for coding := range strings.SplitSeq(value, ",") {
			if coding = strings.ToLower(strings.TrimSpace(coding)); coding != "" && coding != "identity" {
				return true
			}
		}
	}
	return false
}

func unsupportedEncoding(status int) *Error {
	exit := ExitUpstreamServer
	if status > 299 {
		exit = upstreamExit(status)
	}
	return &Error{Code: "unsupported-encoding", Exit: exit,
		Message: fmt.Sprintf("the HTTP %d response has a content coding addition cannot inspect for the access token; it was withheld", status)}
}

func binaryResponse() *Error {
	return &Error{Code: "binary-response", Exit: ExitUsage,
		Message: "the response is not text or JSON; repeat the call with -o <file> to save it"}
}

func networkFailure() *Error {
	return &Error{Code: "network", Message: (&proxy.NetworkError{}).Error(), Exit: ExitUpstreamServer}
}

// readFailure says why a response body stopped: it repeated a token, the user interrupted the command, or the connection broke.
func readFailure(ctx context.Context, err error) *Error {
	switch {
	case errors.Is(err, proxy.ErrCredentialEcho):
		return credentialEcho()
	case ctx.Err() != nil || errors.Is(err, context.Canceled):
		return interrupted()
	}
	return networkFailure()
}

func interrupted() *Error {
	return &Error{Code: "interrupted", Exit: ExitInternal, Message: "interrupted before the command finished"}
}

func credentialEcho() *Error {
	return &Error{Code: "credential-echo", Exit: ExitUpstreamServer,
		Message: "the API response repeated the access token and was withheld"}
}

// copyBody streams src to dst, telling a broken upstream from a broken stdout.
func copyBody(ctx context.Context, dst io.Writer, src io.Reader) error {
	watched := &failureReader{r: src}
	_, err := io.Copy(dst, watched)
	if watched.err != nil {
		return readFailure(ctx, watched.err)
	}
	if typed, ok := errors.AsType[*Error](err); ok {
		return typed
	}
	if err != nil {
		return &Error{Code: "output", Exit: ExitInternal, Message: "writing output: " + err.Error()}
	}
	if ctx.Err() != nil {
		// A cancelled transport can end the body with a clean EOF; the body may then be cut short.
		return interrupted()
	}
	return nil
}

type failureReader struct {
	r   io.Reader
	err error
}

func (f *failureReader) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		f.err = err
	}
	return n, err
}

// isTextual reports whether a response body can go to stdout: text, JSON or XML by its
// Content-Type, or by sniffing its first bytes when the type is missing or unreadable.
func isTextual(contentType string, head []byte) bool {
	if mediaType, _, err := mime.ParseMediaType(contentType); err == nil {
		switch {
		case strings.HasPrefix(mediaType, "text/"), strings.HasSuffix(mediaType, "+json"), strings.HasSuffix(mediaType, "+xml"):
			return true
		}
		switch mediaType {
		case "application/json", "application/xml", "application/x-ndjson", "application/javascript", "application/x-www-form-urlencoded":
			return true
		}
		return false
	}
	return strings.HasPrefix(http.DetectContentType(head), "text/")
}
