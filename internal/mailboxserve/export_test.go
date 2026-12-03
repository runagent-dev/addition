package mailboxserve

// SetFailpoint makes the server's storage fail at the steps fail names.
func SetFailpoint(s *Server, fail func(step string) error) { s.disk.fail = fail }

// InFlight is how many requests are holding a place for their body.
func InFlight(s *Server) int {
	s.flightMu.Lock()
	defer s.flightMu.Unlock()
	n := 0
	for _, c := range s.perIP {
		n += c
	}
	return n
}
