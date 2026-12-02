package vault

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
)

const (
	maxOpFields = 64 << 10
	maxOpText   = 1024
	maxOpToken  = 16 << 10
	maxOpScopes = 512
	// maxOpLogical leaves the logical counter room no honest device can use up.
	maxOpLogical   = 1 << 31
	opStatusActive = AccountActive
)

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func invalidOp(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalidOp}, args...)...)
}

// validateOp checks every field of op before it is stored or applied; nothing in the error repeats a value.
func validateOp(op Op) error {
	b := op.Body
	switch {
	case !uuidPattern.MatchString(op.Author) || !uuidPattern.MatchString(b.Origin):
		return invalidOp("its author and origin must be device ids")
	case op.Seq < 1:
		return invalidOp("its seq must be positive")
	case b.Version != OpVersion:
		return invalidOp("unknown version")
	case b.HLC.Logical > maxOpLogical || b.HLC.Wall < 0:
		return invalidOp("its clock is out of range")
	case len(b.Fields) > maxOpFields:
		return invalidOp("its fields are too large")
	}
	if b.Kind != OpDefault && !uuidPattern.MatchString(b.Record) {
		return invalidOp("its record must be a UUID")
	}
	switch b.Kind {
	case OpClient:
		var f ClientFields
		if err := decodeStrict(b.Fields, &f); err != nil {
			return err
		}
		return validateClient(f)
	case OpConnection:
		var f ConnectionFields
		if err := decodeStrict(b.Fields, &f); err != nil {
			return err
		}
		return validateConnection(f)
	case OpStatus:
		var f StatusFields
		if err := decodeStrict(b.Fields, &f); err != nil {
			return err
		}
		if !uuidPattern.MatchString(f.ConnectionID) || !knownStatus(f.Status) {
			return invalidOp("a status op needs a connection id and a known status")
		}
	case OpTombstone:
		var f TombstoneFields
		if err := decodeStrict(b.Fields, &f); err != nil {
			return err
		}
		if ValidateAccountName(f.Provider, f.Alias) != nil {
			return invalidOp("a tombstone needs a valid provider and alias")
		}
	case OpDefault:
		var f DefaultFields
		if err := decodeStrict(b.Fields, &f); err != nil {
			return err
		}
		if !providerIDPattern.MatchString(f.Provider) || b.Record != f.Provider || !uuidPattern.MatchString(f.Account) {
			return invalidOp("a default op names its provider as record and an account id")
		}
	default:
		return invalidOp("unknown kind")
	}
	return nil
}

func decodeStrict(data json.RawMessage, into any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil || dec.More() {
		return invalidOp("its fields are malformed")
	}
	return nil
}

func knownStatus(s string) bool { return s == opStatusActive || s == AccountNeedsReauth }

func boundedText(s string, limit int) bool { return len(s) <= limit }

func validateClient(f ClientFields) error {
	switch {
	case !providerIDPattern.MatchString(f.Root):
		return invalidOp("a client op needs a valid root")
	case f.ClientID == "" || !boundedText(f.ClientID, maxOpToken) || f.ClientSecret == "" || !boundedText(f.ClientSecret, maxOpToken):
		return invalidOp("a client op needs a client id and secret of bounded size")
	case f.Replaces != "" && !uuidPattern.MatchString(f.Replaces):
		return invalidOp("a client op replaces a client id")
	}
	return nil
}

func validateConnection(f ConnectionFields) error {
	switch {
	case ValidateAccountName(f.Provider, f.Alias) != nil:
		return invalidOp("a connection needs a valid provider and alias")
	case !uuidPattern.MatchString(f.ConnectionID):
		return invalidOp("a connection needs a connection id")
	case !knownStatus(f.Status):
		return invalidOp("unknown status")
	case !boundedText(f.Identity, maxOpText) || !boundedText(f.Subject, maxOpText) || len(f.Scopes) > maxOpScopes:
		return invalidOp("a connection's identity, subject or scopes are too large")
	case slices.ContainsFunc(f.Scopes, func(s string) bool { return s == "" || !boundedText(s, maxOpText) }):
		return invalidOp("a connection's scope is empty or too large")
	}
	if f.Credential == nil {
		return nil
	}
	return validateCredential(*f.Credential)
}

// validateCredential allows the shapes syncedCredential writes: a portable refresh token, a home device, or a
// credential that cannot be refreshed with its access token; never a refreshable access token.
func validateCredential(c CredentialFields) error {
	refreshable := c.RefreshToken != "" || c.RefreshHome != ""
	switch {
	case c.Kind != KindOAuth2 && c.Kind != KindAPIKey:
		return invalidOp("unknown credential kind")
	case canonicalTokenType(c.TokenType) != c.TokenType:
		return invalidOp("unknown token type")
	case c.RefreshToken != "" && c.RefreshHome != "":
		return invalidOp("a refresh token is either carried or kept home, not both")
	case c.RefreshHome != "" && !uuidPattern.MatchString(c.RefreshHome):
		return invalidOp("a refresh home must be a device id")
	case refreshable && (c.AccessToken != "" || !c.ExpiresAt.IsZero()):
		return invalidOp("a refreshable access token never travels")
	case c.Kind == KindAPIKey && (refreshable || c.AccessToken == ""):
		return invalidOp("an API token has its token and no refresh token")
	case !boundedText(c.AccessToken, maxOpToken) || !boundedText(c.RefreshToken, maxOpToken) || !boundedText(c.IssuerClientID, maxOpText):
		return invalidOp("a credential field is too large")
	}
	return nil
}
