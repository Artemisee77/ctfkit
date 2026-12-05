package pivot

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/Artemisee77/ctfkit/engines/osint-scout/internal/model"
)

var (
	emailRe  = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	urlRe    = regexp.MustCompile(`https?://[^\s"'<>)\]]+`)
	handleRe = regexp.MustCompile(`(?:^|[\s,(])@([a-zA-Z0-9_.-]{3,32})`)
)

// Extract analyzes all found items to discover pivotable public entities and graph edges.
func Extract(seed string, findings []model.Finding) ([]model.Pivot, []model.Edge) {
	var pivots []model.Pivot
	var edges []model.Edge

	seenPivot := make(map[string]bool)
	seenEdge := make(map[string]bool)

	addPivot := func(p model.Pivot) {
		key := strings.ToLower(p.Type + "|" + p.Value)
		if p.Value == "" || seenPivot[key] {
			return
		}
		seenPivot[key] = true
		pivots = append(pivots, p)
	}

	addEdge := func(from, to, rel string) {
		if from == "" || to == "" || from == to {
			return
		}
		key := from + "->" + to + "|" + rel
		if seenEdge[key] {
			return
		}
		seenEdge[key] = true
		edges = append(edges, model.Edge{
			From:     from,
			To:       to,
			Relation: rel,
		})
	}

	seedNode := "seed:" + seed

	for _, f := range findings {
		if f.Status != model.StatusFound {
			continue
		}
		srcNode := f.Source
		addEdge(seedNode, srcNode, "found_on")

		if len(f.Metadata) == 0 {
			continue
		}

		// Deterministic iteration order over metadata keys
		keys := make([]string, 0, len(f.Metadata))
		for k := range f.Metadata {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		// Dedicated GPS pivot from EXIF
		if coords, ok := stringVal(f.Metadata["gps_coords"]); ok && coords != "" {
			extra := map[string]string{}
			if mapURL, ok2 := stringVal(f.Metadata["gps_map_url"]); ok2 && mapURL != "" {
				extra["map_url"] = mapURL
			}
			addPivot(model.Pivot{
				Type:       "gps",
				Value:      coords,
				FromSource: f.Source,
				Extra:      extra,
			})
			addEdge(srcNode, "gps:"+coords, "located_at")
		}

		// Explicit cross-platform handles from structured API fields
		for _, field := range []string{"twitter", "github"} {
			if val, ok := stringVal(f.Metadata[field]); ok && val != "" {
				h := "@" + strings.TrimPrefix(val, "@")
				addPivot(model.Pivot{
					Type:       "handle",
					Value:      h,
					FromSource: f.Source,
					Extra:      map[string]string{"platform": field},
				})
				addEdge(srcNode, "handle:"+h, "linked_account")
			}
		}

		// Author / Artist / Software metadata pivots
		for _, field := range []string{"author", "artist", "xmp_creator"} {
			if val, ok := stringVal(f.Metadata[field]); ok && val != "" {
				addPivot(model.Pivot{
					Type:       "author",
					Value:      val,
					FromSource: f.Source,
				})
				addEdge(srcNode, "author:"+val, "authored_by")
			}
		}
		for _, field := range []string{"software", "creator", "producer", "xmp_creator_tool"} {
			if val, ok := stringVal(f.Metadata[field]); ok && val != "" {
				addPivot(model.Pivot{
					Type:       "software",
					Value:      val,
					FromSource: f.Source,
				})
			}
		}

		// Domain-specific structured pivots (IPs, subdomains, MX servers, security issues)
		for _, ip := range stringSlice(f.Metadata["ips"]) {
			addPivot(model.Pivot{Type: "ip", Value: ip, FromSource: f.Source})
			addEdge(srcNode, "ip:"+ip, "resolves_to")
		}
		for _, mx := range stringSlice(f.Metadata["mx_records"]) {
			addPivot(model.Pivot{Type: "mail_server", Value: mx, FromSource: f.Source})
			addEdge(srcNode, "mx:"+mx, "mail_via")
		}
		subCount := 0
		for _, sub := range append(stringSlice(f.Metadata["subdomains"]), stringSlice(f.Metadata["san"])...) {
			if strings.EqualFold(sub, seed) {
				continue
			}
			addPivot(model.Pivot{Type: "subdomain", Value: sub, FromSource: f.Source})
			if subCount < 15 {
				addEdge(srcNode, "subdomain:"+sub, "has_subdomain")
				subCount++
			}
		}
		for _, issue := range stringSlice(f.Metadata["security_issues"]) {
			addPivot(model.Pivot{Type: "security_issue", Value: issue, FromSource: f.Source})
		}

		// Scan string metadata values for public emails, URLs/domains, and @handles
		for _, k := range keys {
			if k == "avatar" || k == "gps_map_url" || k == "md5" || k == "sha256" || k == "mime_type" {
				continue
			}
			s, ok := stringVal(f.Metadata[k])
			if !ok || s == "" {
				continue
			}

			// Website field might omit scheme (e.g. "example.com")
			if k == "website" && !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") && strings.Contains(s, ".") && !strings.Contains(s, " ") {
				s = "https://" + s
			}

			for _, email := range emailRe.FindAllString(s, -1) {
				email = strings.ToLower(strings.TrimRight(email, ".,;:)"))
				addPivot(model.Pivot{
					Type:       "email",
					Value:      email,
					FromSource: f.Source,
				})
				addEdge(srcNode, "email:"+email, "mentions_email")
			}

			for _, rawURL := range urlRe.FindAllString(s, -1) {
				rawURL = strings.TrimRight(rawURL, ".,;:!?")
				u, err := url.Parse(rawURL)
				if err != nil || u.Host == "" {
					continue
				}
				addPivot(model.Pivot{
					Type:       "url",
					Value:      rawURL,
					FromSource: f.Source,
				})
				host := strings.ToLower(u.Hostname())
				if host != "" {
					addPivot(model.Pivot{
						Type:       "domain",
						Value:      host,
						FromSource: f.Source,
					})
					addEdge(srcNode, "domain:"+host, "links_to")
				}
			}

			for _, m := range handleRe.FindAllStringSubmatch(s, -1) {
				if len(m) < 2 {
					continue
				}
				h := "@" + m[1]
				if strings.EqualFold(m[1], seed) {
					continue
				}
				addPivot(model.Pivot{
					Type:       "handle",
					Value:      h,
					FromSource: f.Source,
				})
				addEdge(srcNode, "handle:"+h, "mentions_handle")
			}
		}
	}

	return pivots, edges
}

func stringVal(v any) (string, bool) {
	if v == nil {
		return "", false
	}
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t), true
	case fmt.Stringer:
		return strings.TrimSpace(t.String()), true
	default:
		return "", false
	}
}

func stringSlice(v any) []string {
	if v == nil {
		return nil
	}
	switch s := v.(type) {
	case []string:
		return s
	case []any:
		out := make([]string, 0, len(s))
		for _, item := range s {
			if str, ok := stringVal(item); ok && str != "" {
				out = append(out, str)
			}
		}
		return out
	default:
		return nil
	}
}
