package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Artemisee77/ctfkit/engines/osint-scout/internal/config"
	"github.com/Artemisee77/ctfkit/engines/osint-scout/internal/model"
)

const (
	defaultUserAgent = "ctfkit-osint-scout/0.1 (+https://github.com/Artemisee77/ctfkit)"
	maxBodyBytes     = 512 * 1024 // 512 KB cap per response
)

var (
	ogMetaTagRe = regexp.MustCompile(`(?i)<meta\s+[^>]*?(?:property|name)=["'](og:title|og:description|og:image|description)["'][^>]*?content=["']([^"']*)["'][^>]*?>`)
	ogMetaRevRe = regexp.MustCompile(`(?i)<meta\s+[^>]*?content=["']([^"']*)["'][^>]*?(?:property|name)=["'](og:title|og:description|og:image|description)["'][^>]*?>`)
	htmlTagRe   = regexp.MustCompile(`<[^>]+>`)
)

// UsernameCollector probes public platforms concurrently for a username.
type UsernameCollector struct {
	Client    *http.Client
	Workers   int
	Timeout   time.Duration
	UserAgent string
}

// NewUsernameCollector creates a UsernameCollector with sensible defaults.
func NewUsernameCollector(workers int, timeout time.Duration) *UsernameCollector {
	if workers <= 0 {
		workers = 8
	}
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	return &UsernameCollector{
		Client: &http.Client{
			Timeout: timeout,
		},
		Workers:   workers,
		Timeout:   timeout,
		UserAgent: defaultUserAgent,
	}
}

// Scan probes all provided sites concurrently and returns findings in input order.
func (c *UsernameCollector) Scan(ctx context.Context, username string, sites []config.SiteDefinition) []model.Finding {
	results := make([]model.Finding, len(sites))
	if len(sites) == 0 {
		return results
	}

	type job struct {
		idx  int
		site config.SiteDefinition
	}

	workers := c.Workers
	if workers > len(sites) {
		workers = len(sites)
	}

	jobs := make(chan job, len(sites))
	var wg sync.WaitGroup

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				results[j.idx] = c.probeSite(ctx, username, j.site)
			}
		}()
	}

	for i, s := range sites {
		jobs <- job{idx: i, site: s}
	}
	close(jobs)
	wg.Wait()

	return results
}

func (c *UsernameCollector) probeSite(ctx context.Context, username string, site config.SiteDefinition) model.Finding {
	escaped := url.PathEscape(username)
	profileURL := strings.ReplaceAll(site.URL, "{username}", escaped)
	probeURL := strings.ReplaceAll(site.EffectiveProbeURL(), "{username}", escaped)

	finding := model.Finding{
		Source:    site.Name,
		Category:  site.Category,
		URLOrPath: profileURL,
		Status:    model.StatusNotFound,
		CheckedAt: time.Now().UTC(),
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, probeURL, nil)
	if err != nil {
		finding.Status = model.StatusError
		finding.Error = err.Error()
		return finding
	}

	ua := c.UserAgent
	if ua == "" {
		ua = defaultUserAgent
	}
	req.Header.Set("User-Agent", ua)
	if site.Method == "json_api" {
		req.Header.Set("Accept", "application/json")
	} else {
		req.Header.Set("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8")
	}

	resp, err := c.Client.Do(req)
	if err != nil {
		finding.Status = model.StatusError
		finding.Error = err.Error()
		return finding
	}
	defer resp.Body.Close()

	finding.HTTPStatus = resp.StatusCode

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		finding.Status = model.StatusError
		finding.Error = fmt.Sprintf("read body: %v", err)
		return finding
	}
	bodyStr := string(bodyBytes)

	if resp.StatusCode == site.NotFoundStatus {
		finding.Status = model.StatusNotFound
		return finding
	}
	if resp.StatusCode != site.ExistsStatus {
		if resp.StatusCode >= 400 && resp.StatusCode < 500 {
			finding.Status = model.StatusNotFound
		} else {
			finding.Status = model.StatusError
			finding.Error = fmt.Sprintf("unexpected HTTP status %d", resp.StatusCode)
		}
		return finding
	}

	for _, marker := range site.NotFoundStrings {
		if marker != "" && strings.Contains(bodyStr, marker) {
			finding.Status = model.StatusNotFound
			return finding
		}
	}

	switch site.Method {
	case "json_api":
		meta, ok := parseJSONProfile(bodyBytes, site)
		if !ok {
			finding.Status = model.StatusNotFound
			return finding
		}
		finding.Status = model.StatusFound
		finding.Confidence = model.ConfidenceHigh
		if len(meta) > 0 {
			finding.Metadata = meta
		}

	case "og_meta":
		meta := parseOGMeta(bodyStr)
		finding.Status = model.StatusFound
		if len(meta) > 0 {
			finding.Confidence = model.ConfidenceHigh
			finding.Metadata = meta
		} else {
			finding.Confidence = model.ConfidenceMedium
		}

	case "body_contains":
		finding.Status = model.StatusFound
		finding.Confidence = model.ConfidenceMedium

	default: // status_code
		finding.Status = model.StatusFound
		finding.Confidence = model.ConfidenceMedium
	}

	return finding
}

func parseJSONProfile(body []byte, site config.SiteDefinition) (map[string]any, bool) {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" || trimmed == "null" || trimmed == "[]" || trimmed == "{}" {
		return nil, false
	}

	var root any
	if err := json.Unmarshal(body, &root); err != nil {
		return nil, false
	}
	if root == nil {
		return nil, false
	}

	if site.JSONArrayFirst {
		arr, ok := root.([]any)
		if !ok || len(arr) == 0 {
			return nil, false
		}
		root = arr[0]
	}

	meta := make(map[string]any)
	for outKey, dotPath := range site.Extract {
		if val, ok := lookupDotPath(root, dotPath); ok {
			if s, isStr := val.(string); isStr {
				cleaned := cleanText(s)
				if cleaned != "" {
					meta[outKey] = cleaned
				}
			} else if val != nil {
				meta[outKey] = val
			}
		}
	}

	return meta, true
}

func lookupDotPath(data any, path string) (any, bool) {
	parts := strings.Split(path, ".")
	curr := data
	for _, p := range parts {
		if curr == nil {
			return nil, false
		}
		switch node := curr.(type) {
		case map[string]any:
			next, exists := node[p]
			if !exists {
				return nil, false
			}
			curr = next
		case []any:
			idx, err := strconv.Atoi(p)
			if err != nil || idx < 0 || idx >= len(node) {
				return nil, false
			}
			curr = node[idx]
		default:
			return nil, false
		}
	}
	return curr, curr != nil
}

func parseOGMeta(htmlBody string) map[string]any {
	meta := make(map[string]any)
	extract := func(key, val string) {
		cleaned := cleanText(val)
		if cleaned == "" {
			return
		}
		switch strings.ToLower(key) {
		case "og:title":
			meta["display_name"] = cleaned
		case "og:description", "description":
			if _, exists := meta["bio"]; !exists {
				meta["bio"] = cleaned
			}
		case "og:image":
			meta["avatar"] = cleaned
		}
	}

	for _, m := range ogMetaTagRe.FindAllStringSubmatch(htmlBody, -1) {
		extract(m[1], m[2])
	}
	for _, m := range ogMetaRevRe.FindAllStringSubmatch(htmlBody, -1) {
		extract(m[2], m[1])
	}
	return meta
}

func cleanText(s string) string {
	s = html.UnescapeString(s)
	s = htmlTagRe.ReplaceAllString(s, " ")
	s = strings.Join(strings.Fields(s), " ")
	return strings.TrimSpace(s)
}
