package service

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
