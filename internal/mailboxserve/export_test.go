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

// Reads is how many blobs the server read from disk.
func Reads(s *Server) int64 { return s.disk.reads.Load() }

// Listed is how many names list requests went through.
func Listed(s *Server) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listed
}

// Resolves is how many times the server resolved a group's whole chain.
func Resolves(s *Server) int64 { return s.disk.resolves.Load() }

// Buckets is how many client addresses the rate limiter remembers.
func Buckets(s *Server) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.buckets)
}

// ChangeBytesUsed is what a group's membership changes take of their budget.
func ChangeBytesUsed(s *Server, group string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if g := s.groups[group]; g != nil {
		return g.changeBytes
	}
	return -1
}
