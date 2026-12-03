package netserve

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type bucket struct {
	tokens float64
	last   time.Time
}

// Rate is a token bucket per key, remembering at most max keys: past that, full ones are forgotten, then the idlest.
type Rate struct {
	perSecond float64
	burst     float64
	max       int
	mu        sync.Mutex
	buckets   map[string]*bucket
}

func NewRate(perSecond float64, burst, max int) *Rate {
	return &Rate{perSecond: perSecond, burst: float64(burst), max: max, buckets: map[string]*bucket{}}
}

// Take spends n tokens of key's bucket; when it holds fewer, it spends none and reports false.
func (r *Rate) Take(key string, n float64, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.refilled(key, now)
	if b.tokens < n {
		return false
	}
	b.tokens -= n
	return true
}

// Charge is a penalty: it spends up to n tokens, as many as key's bucket holds.
func (r *Rate) Charge(key string, n float64, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.refilled(key, now)
	b.tokens = max(0, b.tokens-n)
}

func (r *Rate) refilled(key string, now time.Time) *bucket {
	b, ok := r.buckets[key]
	if !ok && len(r.buckets) >= r.max {
		r.forget(now)
	}
	if !ok {
		b = &bucket{tokens: r.burst, last: now}
		r.buckets[key] = b
	}
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = min(r.burst, b.tokens+elapsed*r.perSecond)
	}
	b.last = now
	return b
}

// Len is how many keys are remembered.
func (r *Rate) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.buckets)
}

func (r *Rate) forget(now time.Time) {
	for key, b := range r.buckets {
		if b.tokens+now.Sub(b.last).Seconds()*r.perSecond >= r.burst {
			delete(r.buckets, key) // full again: forgetting it changes nothing
		}
	}
	for len(r.buckets) >= r.max {
		idlest, at := "", now
		for key, b := range r.buckets {
			if b.last.Before(at) || idlest == "" {
				idlest, at = key, b.last
			}
		}
		delete(r.buckets, idlest)
	}
}

// ClientAddr is who a request counts against: the connection's address, or, only when header is configured, the
// last address the reverse proxy in front put in it.
func ClientAddr(r *http.Request, header string) string {
	if header != "" {
		if values := r.Header.Values(header); len(values) > 0 {
			parts := strings.Split(values[len(values)-1], ",")
			if ip := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); ip != nil {
				return addressGroup(ip.String())
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return addressGroup(host)
}

// addressGroup is what one client counts as: its IPv4 address, or its IPv6 /64, which one host can fill alone.
func addressGroup(host string) string {
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() != nil {
		return host
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// HostName is the name in a Host header or allow-list entry: lower case, without port, brackets or trailing dot.
func HostName(hostport string) string {
	host := hostport
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
}
