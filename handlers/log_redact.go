package handlers

import "strings"

// shareLogRef is the journal form of a share id. Auth rate-limit keys are
// synthetic and are left intact. A real share id is the capability itself,
// so the journal keeps only an 8-character prefix.
func shareLogRef(id string) string {
	if id == "" || strings.HasPrefix(id, "auth_") || len(id) <= 8 {
		return id
	}
	return id[:8] + "..."
}

// redactLogPath shortens share ids in request paths before they are written
// to the journal. The query string is left in place.
func redactLogPath(raw string) string {
	path, query, hasQuery := strings.Cut(raw, "?")
	redacted := redactShareIDInPath(path)
	if hasQuery {
		return redacted + "?" + query
	}
	return redacted
}

func redactShareIDInPath(path string) string {
	prefixes := []string{"/api/public/shares/", "/shared/"}
	for _, prefix := range prefixes {
		idx := strings.Index(path, prefix)
		if idx < 0 {
			continue
		}
		start := idx + len(prefix)
		rest := path[start:]
		end := strings.IndexByte(rest, '/')
		id := rest
		suffix := ""
		if end >= 0 {
			id = rest[:end]
			suffix = rest[end:]
		}
		if id == "" {
			return path
		}
		return path[:start] + shareLogRef(id) + suffix
	}
	return path
}
