package service

import "github.com/runagent-dev/addition/internal/catalog"

// ProviderListing is one provider of the catalog.
type ProviderListing struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	AuthType     string   `json:"auth_type"`
	AuthMethods  []string `json:"auth_methods"`
	Extends      *string  `json:"extends"`
	IdentityRoot string   `json:"identity_root"`
	Connectable  bool     `json:"connectable"`
}

// Providers lists the catalog's providers.
func (s *Service) Providers() ([]ProviderListing, error) {
	c, err := s.loadCatalog()
	if err != nil {
		return nil, err
	}
	rows := []ProviderListing{}
	for _, p := range c.Providers() {
		root, err := c.IdentityRoot(p.ID)
		if err != nil {
			return nil, err
		}
		row := ProviderListing{ID: p.ID, Name: p.Name, AuthType: p.AuthType, AuthMethods: append([]string{}, p.AuthMethods()...), IdentityRoot: root, Connectable: c.Connectable(p.ID)}
		if p.Extends != "" {
			row.Extends = &p.Extends
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// AppListing is an app a person can connect, with what connecting it takes.
type AppListing struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	AuthMethods   []string `json:"auth_methods"`
	DefaultMethod string   `json:"default_method"`
	// IdentityRoot owns the OAuth client the app's OAuth connections use.
	IdentityRoot string `json:"identity_root"`
	// Token says where to create a token, for an app that can be connected with one.
	Token *TokenHelp `json:"token"`
}

// TokenHelp is where and how the person creates a token for an app.
type TokenHelp struct {
	CreateURL    string   `json:"create_url"`
	Instructions []string `json:"instructions"`
}

// Apps lists the catalog's connectable apps.
func (s *Service) Apps() ([]AppListing, error) {
	c, err := s.loadCatalog()
	if err != nil {
		return nil, err
	}
	rows := []AppListing{}
	for _, p := range c.Providers() {
		if !c.Connectable(p.ID) {
			continue
		}
		row := AppListing{ID: p.ID, Name: p.Name, AuthMethods: append([]string{}, p.AuthMethods()...), DefaultMethod: p.AuthType, IdentityRoot: p.IdentityRoot}
		if p.APIKey != nil && p.Supports(catalog.MethodAPIKey) {
			row.Token = &TokenHelp{CreateURL: p.APIKey.CreateURL, Instructions: append([]string{}, p.APIKey.Instructions...)}
		}
		rows = append(rows, row)
	}
	return rows, nil
}
