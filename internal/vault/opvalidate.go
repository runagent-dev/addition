package vault

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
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
	_, err := canonicalOp(op)
	return err
}

// canonicalOp validates op and returns it with its fields in the one encoding this binary hashes, size-checks
// and stores: the fields decoded strictly and encoded again. Ops that differ only in how their JSON was
// written become the same op, so every tie-break and every limit sees the same bytes.
func canonicalOp(op Op) (Op, error) {
	b := op.Body
	switch {
	case !uuidPattern.MatchString(op.Author) || !uuidPattern.MatchString(b.Origin):
		return Op{}, invalidOp("its author and origin must be device ids")
	case op.Seq < 1:
		return Op{}, invalidOp("its seq must be positive")
	case b.Version != OpVersion:
		return Op{}, invalidOp("unknown version")
	case b.HLC.Logical > maxOpLogical || b.HLC.Wall < 0:
		return Op{}, invalidOp("its clock is out of range")
	case len(b.Fields) > maxOpFields:
		return Op{}, invalidOp("its fields are too large")
	case b.Kind != OpDefault && !uuidPattern.MatchString(b.Record):
		return Op{}, invalidOp("its record must be a UUID")
	}
	fields, err := checkedFields(b)
	if err != nil {
		return Op{}, err
	}
	canonical, err := json.Marshal(fields)
	if err != nil {
		return Op{}, invalidOp("its fields are malformed")
	}
	if len(canonical) > maxOpFields {
		return Op{}, invalidOp("its fields are too large")
	}
	op.Body.Fields = canonical
	return op, nil
}

// checkedFields decodes and validates the fields of b's kind.
func checkedFields(b OpBody) (any, error) {
	switch b.Kind {
	case OpClient:
		var f ClientFields
		if err := decodeStrict(b.Fields, &f); err != nil {
			return nil, err
		}
		return f, validateClient(f)
	case OpConnection:
		var f ConnectionFields
		if err := decodeStrict(b.Fields, &f); err != nil {
			return nil, err
		}
		return f, validateConnection(f)
	case OpStatus:
		var f StatusFields
		if err := decodeStrict(b.Fields, &f); err != nil {
			return nil, err
		}
		if !uuidPattern.MatchString(f.ConnectionID) || !knownStatus(f.Status) {
			return nil, invalidOp("a status op needs a connection id and a known status")
		}
		return f, nil
	case OpTombstone:
		var f TombstoneFields
		if err := decodeStrict(b.Fields, &f); err != nil {
			return nil, err
		}
		if ValidateAccountName(f.Provider, f.Alias) != nil {
			return nil, invalidOp("a tombstone needs a valid provider and alias")
		}
		return f, nil
	case OpDefault:
		var f DefaultFields
		if err := decodeStrict(b.Fields, &f); err != nil {
			return nil, err
		}
		if !providerIDPattern.MatchString(f.Provider) || b.Record != f.Provider || !uuidPattern.MatchString(f.Account) {
			return nil, invalidOp("a default op names its provider as record and an account id")
		}
		return f, nil
	}
	return nil, invalidOp("unknown kind")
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
	if echoes(f, f.Credential.AccessToken, f.Credential.RefreshToken) {
		return invalidOp("a connection's identity, subject or scopes repeat its credential")
	}
	return validateCredential(*f.Credential)
}

// minEchoedSecret is the shortest secret looked for in names; shorter values match too much by chance.
const minEchoedSecret = 8

// echoes reports whether f's identity, subject or scopes contain any of secrets, raw or URL-escaped.
func echoes(f ConnectionFields, secrets ...string) bool {
	names := append([]string{f.Identity, f.Subject}, f.Scopes...)
	for _, secret := range secrets {
		if len(secret) < minEchoedSecret {
			continue
		}
		for _, form := range []string{secret, url.QueryEscape(secret), url.PathEscape(secret)} {
			if slices.ContainsFunc(names, func(name string) bool { return strings.Contains(name, form) }) {
				return true
			}
		}
	}
	return false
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
	case !boundedText(c.AccessToken, maxOpToken) || !boundedText(c.RefreshToken, maxOpToken) || !boundedText(c.IssuerClientID, maxOpToken):
		return invalidOp("a credential field is too large")
	case !c.ExpiresAt.IsZero() && (c.ExpiresAt.UTC().Year() < 2000 || c.ExpiresAt.UTC().Year() > 9999):
		return invalidOp("the expiry is outside years 2000 to 9999")
	}
	return nil
}

// CheckOutgoingOp refuses one of this device's ops that must not leave it: malformed, or carrying a refresh
// token of a provider that rotates them. Sync checks every op before sealing it for the mailbox.
func CheckOutgoingOp(op Op, rotates RotationPolicy) error {
	_, err := validateForeignOp(op, maxOpWall, rotates)
	return err
}

const maxOpWall = int64(1) << 62

// ValidateOp checks every field of op as storing or applying it would; a caller that only reads an op's labels
// uses those of an op that passes.
func ValidateOp(op Op) error { return validateOp(op) }
