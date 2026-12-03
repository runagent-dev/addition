package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/vault"
)

// ClientAdded reports a stored OAuth client; its fields are in the order the CLI has always printed them.
type ClientAdded struct {
	ClientID string `json:"client_id"`
	Provider string `json:"provider"`
	Replaced bool   `json:"replaced"`
}

// ClientFile is a downloaded OAuth client JSON: Name for messages, Read for its bytes. The service never opens a path itself.
type ClientFile struct {
	Name string
	Read func() ([]byte, error)
}

// AddClient stores the OAuth client in file for the identity root provider, replacing any there.
func (s *Service) AddClient(ctx context.Context, providerID string, file ClientFile) (ClientAdded, error) {
	return s.addClient(ctx, providerID, file, nil)
}

// addClient stores the client in file; with expect, only while the root's current client is still that one,
// its id and secret both.
func (s *Service) addClient(ctx context.Context, providerID string, file ClientFile, expect *vault.OAuthClient) (ClientAdded, error) {
	c, err := s.loadCatalog()
	if err != nil {
		return ClientAdded{}, err
	}
	provider, err := identityRootProvider(c, providerID)
	if err != nil {
		return ClientAdded{}, err
	}
	client, err := readDesktopClient(file)
	if err != nil {
		return ClientAdded{}, err
	}
	client.Provider = provider.ID
	st, err := s.openVault(ctx)
	if err != nil {
		return ClientAdded{}, err
	}
	defer st.Close()
	replaced := true
	err = st.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		current, err := tx.GetOAuthClient(ctx, provider.ID)
		if errors.Is(err, vault.ErrNotFound) {
			replaced = false
		} else if err != nil {
			return err
		}
		if expect != nil && (current.ClientID != expect.ClientID || current.ClientSecret != expect.ClientSecret) {
			return &Error{Code: "client-changed", Exit: ExitUsage, Message: "the " + provider.ID + " client changed meanwhile; nothing was stored"}
		}
		return tx.PutOAuthClient(ctx, client)
	})
	if err != nil {
		return ClientAdded{}, commitError(err)
	}
	return ClientAdded{Provider: provider.ID, ClientID: client.ClientID, Replaced: replaced}, nil
}

type clientFileEntry struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

func badClientFile(format string, args ...any) *Error {
	return &Error{Code: "bad-client-file", Message: fmt.Sprintf(format, args...), Exit: ExitUsage}
}

// readDesktopClient parses Google's downloaded client JSON, accepting only "Desktop app" clients.
func readDesktopClient(file ClientFile) (vault.OAuthClient, error) {
	path := file.Name
	if file.Read == nil {
		return vault.OAuthClient{}, badClientFile("no client file given")
	}
	data, err := file.Read()
	if err != nil {
		return vault.OAuthClient{}, badClientFile("read client file: %v", err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return vault.OAuthClient{}, badClientFile("%s is not JSON", path)
	}
	if _, isWeb := doc["web"]; isWeb {
		return vault.OAuthClient{}, &Error{Code: "web-client", Exit: ExitUsage, Message: "this is a \"Web application\" client; " +
			"create an OAuth client of type \"Desktop app\" instead, which allows the loopback redirect addition uses"}
	}
	raw, ok := doc["installed"]
	if !ok {
		return vault.OAuthClient{}, badClientFile("%s has no \"installed\" client; download the JSON of a \"Desktop app\" OAuth client", path)
	}
	var entry clientFileEntry
	if err := json.Unmarshal(raw, &entry); err != nil || entry.ClientID == "" || entry.ClientSecret == "" {
		return vault.OAuthClient{}, badClientFile("%s needs installed.client_id and installed.client_secret", path)
	}
	return vault.OAuthClient{ClientID: entry.ClientID, ClientSecret: entry.ClientSecret}, nil
}

// ClientListing is a stored OAuth client without its secret.
type ClientListing struct {
	Provider  string    `json:"provider"`
	ClientID  string    `json:"client_id"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ListClients lists the stored OAuth clients.
func (s *Service) ListClients(ctx context.Context) ([]ClientListing, error) {
	st, err := s.openForReading(ctx)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	clients, err := st.ListOAuthClients(ctx)
	if err != nil {
		return nil, vaultError(err)
	}
	rows := []ClientListing{}
	for _, c := range clients {
		rows = append(rows, ClientListing{Provider: c.Provider, ClientID: c.ClientID, CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt})
	}
	return rows, nil
}

// identityRootProvider resolves id to the OAuth provider that owns a client its apps share.
func identityRootProvider(c *catalog.Catalog, id string) (*catalog.Provider, error) {
	p, ok := c.Provider(id)
	if !ok {
		return nil, &Error{Code: "unknown-provider", Message: "unknown provider (see `addition providers`)", Exit: ExitUsage}
	}
	root, err := c.IdentityRoot(id)
	if err != nil {
		return nil, err
	}
	if root != id {
		return nil, &Error{Code: "not-identity-root", Exit: ExitUsage,
			Message: fmt.Sprintf("%s apps share the OAuth client of %s; run `addition client add %s`", id, root, root)}
	}
	if p.OAuth2 == nil {
		return nil, &Error{Code: "not-oauth", Message: fmt.Sprintf("%s does not use OAuth", id), Exit: ExitUsage}
	}
	return p, nil
}
