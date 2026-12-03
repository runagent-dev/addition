package mailboxserve

// SetFailpoint makes the server's storage fail at the steps fail names.
func SetFailpoint(s *Server, fail func(step string) error) { s.disk.fail = fail }
