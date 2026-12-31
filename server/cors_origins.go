package server

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

// ParseCORSOrigins parses ARTEX_CORS_ORIGINS: a comma-separated list of exact
// origins of consoles served from another host. Each entry is
// https://host[:port]; http:// is accepted for a loopback host only. No path,
// query, fragment, credentials, wildcard or IPv6 literal. The result holds the
// canonical form of each origin (canonicalCORSOrigin), without duplicates.
//
// As in ParseFrameAncestors, a rejected entry is reported by its 1-based index
// and a fixed reason; its value never reaches the log.
func ParseCORSOrigins(raw string) ([]string, error) {
	seen := make(map[string]bool)
	origins := make([]string, 0)
	for i, part := range strings.Split(raw, ",") {
		entry := i + 1
		origin := strings.TrimSpace(part)
		if origin == "" {
			continue
		}
		u, err := url.Parse(origin)
		if err != nil || u.Opaque != "" || (u.Scheme != "https" && u.Scheme != "http") {
			return nil, fmt.Errorf("entry %d: invalid origin, use https://host[:port]", entry)
		}
		if u.Host == "" || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(origin, "#") {
			return nil, fmt.Errorf("entry %d: invalid origin, use scheme://host[:port] with no path, query, fragment or credentials", entry)
		}
		if strings.ContainsAny(u.Host, "*;'\" \t\r\n%[]") {
			return nil, fmt.Errorf("entry %d: invalid origin, wildcard, control characters and IPv6 literals are not allowed", entry)
		}
		host, err := idna.Lookup.ToASCII(u.Hostname())
		if err != nil || host == "" {
			return nil, fmt.Errorf("entry %d: invalid origin, hostname is not valid", entry)
		}
		host = strings.ToLower(host)
		if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
			return nil, fmt.Errorf("entry %d: invalid origin, hostname has an empty label", entry)
		}
		if u.Scheme == "http" && !isLoopbackHost(host) {
			return nil, fmt.Errorf("entry %d: invalid origin, http:// is accepted for a loopback host only", entry)
		}
		if port := u.Port(); port != "" {
			n, err := strconv.Atoi(port)
			if err != nil || n < 1 || n > 65535 {
				return nil, fmt.Errorf("entry %d: invalid origin, port must be between 1 and 65535", entry)
			}
			host += ":" + port
		}
		canonical := u.Scheme + "://" + hostWithPort(host, u.Scheme)
		if !seen[canonical] {
			seen[canonical] = true
			origins = append(origins, canonical)
		}
	}
	return origins, nil
}

// canonicalCORSOrigin is the form origins are compared in: lower-case scheme and
// host, and always a port (the scheme's default when the origin names none).
func canonicalCORSOrigin(raw string) (string, bool) {
	o, ok := parseOriginHeader(raw)
	if !ok {
		return "", false
	}
	scheme := strings.ToLower(o.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", false
	}
	return scheme + "://" + hostWithPort(o.Host, scheme), true
}

// originListed reports whether the request carries exactly one Origin header
// and it is one of ARTEX_CORS_ORIGINS.
func (s *Server) originListed(r *http.Request) bool {
	if len(s.corsOrigins) == 0 {
		return false
	}
	values := r.Header.Values("Origin")
	if len(values) != 1 {
		return false
	}
	origin, ok := canonicalCORSOrigin(values[0])
	if !ok {
		return false
	}
	_, listed := s.corsOrigins[origin]
	return listed
}

// WithCORSOrigins lets consoles served from the given origins
// (ParseCORSOrigins) call the API and open its WebSockets. Empty keeps the
// console's own origin as the only one.
func WithCORSOrigins(origins []string) Option {
	return func(s *Server) {
		s.corsOrigins = make(map[string]struct{}, len(origins))
		for _, o := range origins {
			s.corsOrigins[o] = struct{}{}
		}
	}
}

// WithAPIOnly turns the embedded console off: every path outside /api/ answers 404.
func WithAPIOnly(on bool) Option { return func(s *Server) { s.apiOnly = on } }
