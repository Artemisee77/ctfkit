package collector

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Artemisee77/ctfkit/engines/osint-scout/internal/model"
)

const (
	defaultCrtShURL = "https://crt.sh/?q=%%25.%s&output=json"
	defaultRDAPURL  = "https://rdap.org/domain/%s"
)

var securityHeaderNames = []string{
	"Strict-Transport-Security",
	"Content-Security-Policy",
	"X-Frame-Options",
	"X-Content-Type-Options",
	"Referrer-Policy",
}

// DomainCollector performs passive, public domain reconnaissance in parallel.
type DomainCollector struct {
	Client            *http.Client
	Timeout           time.Duration
	IncludeSubdomains bool
	CrtShURLFmt       string
	RDAPURLFmt        string
	Resolver          *net.Resolver
}

// NewDomainCollector returns a DomainCollector with safe defaults.
func NewDomainCollector(timeout time.Duration, includeSubdomains bool) *DomainCollector {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &DomainCollector{
		Client: &http.Client{
			Timeout: timeout,
		},
		Timeout:           timeout,
		IncludeSubdomains: includeSubdomains,
		CrtShURLFmt:       defaultCrtShURL,
		RDAPURLFmt:        defaultRDAPURL,
		Resolver:          net.DefaultResolver,
	}
}

// NormalizeDomain cleans a raw domain or URL into a bare lowercase hostname.
func NormalizeDomain(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("domain cannot be empty")
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", fmt.Errorf("invalid url %q: %w", raw, err)
		}
		s = u.Hostname()
	} else {
		// Strip any path or port
		if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
			s = s[:idx]
		}
		if host, _, err := net.SplitHostPort(s); err == nil {
			s = host
		}
	}
	s = strings.ToLower(strings.Trim(s, ". "))
	if s == "" || !strings.Contains(s, ".") || strings.ContainsAny(s, " \t\r\n") {
		return "", fmt.Errorf("invalid domain %q", raw)
	}
	return s, nil
}

// Scan runs all passive domain collectors concurrently and returns findings in deterministic order.
func (c *DomainCollector) Scan(ctx context.Context, rawTarget string) (string, []model.Finding, error) {
	domain, err := NormalizeDomain(rawTarget)
	if err != nil {
		return "", nil, err
	}

	type task func() model.Finding
	tasks := []task{
		func() model.Finding { return c.collectDNS(ctx, domain) },
		func() model.Finding { return c.collectTLS(ctx, domain) },
		func() model.Finding { return c.collectHTTPAndHeaders(ctx, domain) },
		func() model.Finding { return c.collectPublicFiles(ctx, domain) },
		func() model.Finding { return c.collectRDAP(ctx, domain) },
	}
	if c.IncludeSubdomains {
		tasks = append(tasks, func() model.Finding { return c.collectSubdomains(ctx, domain) })
	}

	findings := make([]model.Finding, len(tasks))
	var wg sync.WaitGroup
	for i, t := range tasks {
		wg.Add(1)
		go func(idx int, fn task) {
			defer wg.Done()
			findings[idx] = fn()
		}(i, t)
	}
	wg.Wait()

	return domain, findings, nil
}

func (c *DomainCollector) collectDNS(ctx context.Context, domain string) model.Finding {
	f := model.Finding{
		Source:    "dns_records",
		Category:  "dns",
		URLOrPath: domain,
		Status:    model.StatusNotFound,
		CheckedAt: time.Now().UTC(),
	}

	dnsCtx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	res := c.Resolver
	if res == nil {
		res = net.DefaultResolver
	}

	meta := map[string]any{}

	if ipAddrs, err := res.LookupIPAddr(dnsCtx, domain); err == nil && len(ipAddrs) > 0 {
		var ipv4, ipv6 []string
		for _, ip := range ipAddrs {
			if ip.IP.To4() != nil {
				ipv4 = append(ipv4, ip.IP.String())
			} else {
				ipv6 = append(ipv6, ip.IP.String())
			}
		}
		sort.Strings(ipv4)
		sort.Strings(ipv6)
		if len(ipv4) > 0 {
			meta["ips"] = ipv4
		}
		if len(ipv6) > 0 {
			meta["ipv6"] = ipv6
		}
	}

	if nsRecs, err := res.LookupNS(dnsCtx, domain); err == nil && len(nsRecs) > 0 {
		ns := make([]string, 0, len(nsRecs))
		for _, n := range nsRecs {
			ns = append(ns, strings.TrimSuffix(strings.ToLower(n.Host), "."))
		}
		sort.Strings(ns)
		meta["nameservers"] = ns
	}

	if mxRecs, err := res.LookupMX(dnsCtx, domain); err == nil && len(mxRecs) > 0 {
		mx := make([]string, 0, len(mxRecs))
		for _, m := range mxRecs {
			mx = append(mx, strings.TrimSuffix(strings.ToLower(m.Host), "."))
		}
		meta["mx_records"] = mx
	}

	txtRecs, _ := res.LookupTXT(dnsCtx, domain)
	dmarcRecs, _ := res.LookupTXT(dnsCtx, "_dmarc."+domain)
	spfStatus, dmarcStatus, secIssues := analyzeEmailSecurity(txtRecs, dmarcRecs)
	meta["spf"] = spfStatus
	meta["dmarc"] = dmarcStatus
	if len(txtRecs) > 0 {
		meta["txt_count"] = len(txtRecs)
	}
	if len(secIssues) > 0 {
		meta["security_issues"] = secIssues
	}

	_, hasIP := meta["ips"]
	_, hasNS := meta["nameservers"]
	if hasIP || hasNS || len(txtRecs) > 0 {
		f.Status = model.StatusFound
		f.Confidence = model.ConfidenceHigh
	} else {
		f.Status = model.StatusNotFound
		f.Confidence = model.ConfidenceLow
	}
	f.Metadata = meta
	return f
}

func analyzeEmailSecurity(txtRecs, dmarcRecs []string) (spfStatus, dmarcStatus string, issues []string) {
	spfStatus = "missing"
	for _, t := range txtRecs {
		low := strings.ToLower(strings.TrimSpace(t))
		if strings.HasPrefix(low, "v=spf1") {
			switch {
			case strings.Contains(low, "-all"):
				spfStatus = "strict (-all)"
			case strings.Contains(low, "~all"):
				spfStatus = "softfail (~all)"
			case strings.Contains(low, "+all"):
				spfStatus = "unsafe (+all)"
				issues = append(issues, "SPF uses +all (allows any sender)")
			default:
				spfStatus = "present"
			}
			break
		}
	}
	if spfStatus == "missing" {
		issues = append(issues, "Missing SPF record")
	}

	dmarcStatus = "missing"
	for _, t := range dmarcRecs {
		low := strings.ToLower(strings.TrimSpace(t))
		if strings.HasPrefix(low, "v=dmarc1") {
			switch {
			case strings.Contains(low, "p=reject"):
				dmarcStatus = "strict (p=reject)"
			case strings.Contains(low, "p=quarantine"):
				dmarcStatus = "moderate (p=quarantine)"
			case strings.Contains(low, "p=none"):
				dmarcStatus = "monitor-only (p=none)"
				issues = append(issues, "DMARC policy is p=none (no spoofing enforcement)")
			default:
				dmarcStatus = "present"
			}
			break
		}
	}
	if dmarcStatus == "missing" {
		issues = append(issues, "Missing DMARC record (email spoofing risk)")
	}
	return spfStatus, dmarcStatus, issues
}

func (c *DomainCollector) collectTLS(ctx context.Context, domain string) model.Finding {
	f := model.Finding{
		Source:    "tls_certificate",
		Category:  "tls",
		URLOrPath: fmt.Sprintf("https://%s:443", domain),
		Status:    model.StatusNotFound,
		CheckedAt: time.Now().UTC(),
	}

	dialer := &net.Dialer{Timeout: c.Timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(domain, "443"))
	if err != nil {
		f.Status = model.StatusError
		f.Error = err.Error()
		return f
	}
	defer rawConn.Close()

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         domain,
		InsecureSkipVerify: true, // passive cert inspection only
	})
	_ = tlsConn.SetDeadline(time.Now().Add(c.Timeout))
	if err := tlsConn.Handshake(); err != nil {
		f.Status = model.StatusError
		f.Error = err.Error()
		return f
	}
	defer tlsConn.Close()

	certs := tlsConn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return f
	}
	leaf := certs[0]

	sans := make([]string, 0, len(leaf.DNSNames))
	seen := map[string]bool{}
	for _, n := range leaf.DNSNames {
		clean := strings.ToLower(strings.TrimPrefix(n, "*."))
		if clean != "" && !seen[clean] {
			seen[clean] = true
			sans = append(sans, clean)
		}
	}
	sort.Strings(sans)

	daysLeft := int(time.Until(leaf.NotAfter).Hours() / 24)
	meta := map[string]any{
		"issuer":         leaf.Issuer.CommonName,
		"subject":        leaf.Subject.CommonName,
		"not_before":     leaf.NotBefore.UTC().Format("2006-01-02"),
		"not_after":      leaf.NotAfter.UTC().Format("2006-01-02"),
		"days_remaining": daysLeft,
		"san_count":      len(sans),
	}
	if len(sans) > 0 {
		if len(sans) > 25 {
			meta["san"] = sans[:25]
		} else {
			meta["san"] = sans
		}
	}
	if daysLeft < 0 {
		meta["security_issues"] = []string{"TLS certificate is expired"}
	}

	f.Status = model.StatusFound
	f.Confidence = model.ConfidenceHigh
	f.Metadata = meta
	return f
}

func (c *DomainCollector) collectHTTPAndHeaders(ctx context.Context, domain string) model.Finding {
	f := model.Finding{
		Source:    "http_security",
		Category:  "web",
		URLOrPath: "https://" + domain,
		Status:    model.StatusError,
		CheckedAt: time.Now().UTC(),
	}

	var resp *http.Response
	var err error
	for _, scheme := range []string{"https", "http"} {
		targetURL := fmt.Sprintf("%s://%s", scheme, domain)
		reqCtx, cancel := context.WithTimeout(ctx, c.Timeout)
		req, reqErr := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
		if reqErr != nil {
			cancel()
			continue
		}
		req.Header.Set("User-Agent", defaultUserAgent)
		resp, err = c.Client.Do(req)
		cancel()
		if err == nil {
			f.URLOrPath = targetURL
			break
		}
	}
	if err != nil || resp == nil {
		if err != nil {
			f.Error = err.Error()
		}
		return f
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))

	present, missing := auditSecurityHeaders(resp.Header)
	meta := map[string]any{
		"final_url":       resp.Request.URL.String(),
		"security_score":  fmt.Sprintf("%d/%d", len(present), len(securityHeaderNames)),
		"present_headers": present,
		"missing_headers": missing,
	}
	if srv := strings.TrimSpace(resp.Header.Get("Server")); srv != "" {
		meta["server"] = srv
	}
	if xpb := strings.TrimSpace(resp.Header.Get("X-Powered-By")); xpb != "" {
		meta["powered_by"] = xpb
	}
	if len(missing) > 0 {
		meta["security_issues"] = []string{"Missing security headers: " + strings.Join(missing, ", ")}
	}

	f.Status = model.StatusFound
	f.Confidence = model.ConfidenceHigh
	f.HTTPStatus = resp.StatusCode
	f.Metadata = meta
	return f
}

func auditSecurityHeaders(h http.Header) (present, missing []string) {
	for _, name := range securityHeaderNames {
		if strings.TrimSpace(h.Get(name)) != "" {
			present = append(present, name)
		} else {
			missing = append(missing, name)
		}
	}
	return present, missing
}

func (c *DomainCollector) collectPublicFiles(ctx context.Context, domain string) model.Finding {
	f := model.Finding{
		Source:    "public_files",
		Category:  "web",
		URLOrPath: fmt.Sprintf("https://%s/robots.txt", domain),
		Status:    model.StatusNotFound,
		CheckedAt: time.Now().UTC(),
	}

	meta := map[string]any{}

	if body, ok := c.fetchSmallText(ctx, fmt.Sprintf("https://%s/robots.txt", domain)); ok {
		disallows := parseRobotsDisallow(body)
		meta["robots_txt"] = "found"
		if len(disallows) > 0 {
			meta["disallow_paths"] = disallows
		}
		f.Status = model.StatusFound
		f.Confidence = model.ConfidenceHigh
	} else {
		meta["robots_txt"] = "not_found"
	}

	if body, ok := c.fetchSmallText(ctx, fmt.Sprintf("https://%s/.well-known/security.txt", domain)); ok {
		meta["security_txt"] = "found"
		for _, line := range strings.Split(body, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(strings.ToLower(trimmed), "contact:") {
				meta["security_contact"] = strings.TrimSpace(trimmed[len("contact:"):])
				break
			}
		}
		f.Status = model.StatusFound
		f.Confidence = model.ConfidenceHigh
	} else {
		meta["security_txt"] = "not_found"
	}

	f.Metadata = meta
	return f
}

func parseRobotsDisallow(body string) []string {
	var paths []string
	seen := map[string]bool{}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(line), "disallow:") {
			p := strings.TrimSpace(line[len("disallow:"):])
			if p != "" && p != "/" && !seen[p] {
				seen[p] = true
				paths = append(paths, p)
				if len(paths) >= 20 {
					break
				}
			}
		}
	}
	return paths
}

func (c *DomainCollector) collectSubdomains(ctx context.Context, domain string) model.Finding {
	queryURL := fmt.Sprintf(c.CrtShURLFmt, url.QueryEscape(domain))
	f := model.Finding{
		Source:    "crtsh_subdomains",
		Category:  "subdomains",
		URLOrPath: fmt.Sprintf("https://crt.sh/?q=%%25.%s", domain),
		Status:    model.StatusNotFound,
		CheckedAt: time.Now().UTC(),
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, queryURL, nil)
	if err != nil {
		f.Status = model.StatusError
		f.Error = err.Error()
		return f
	}
	req.Header.Set("User-Agent", defaultUserAgent)

	resp, err := c.Client.Do(req)
	if err != nil {
		f.Status = model.StatusError
		f.Error = err.Error()
		return f
	}
	defer resp.Body.Close()

	f.HTTPStatus = resp.StatusCode
	if resp.StatusCode != http.StatusOK {
		f.Status = model.StatusError
		f.Error = fmt.Sprintf("crt.sh returned HTTP %d", resp.StatusCode)
		return f
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		f.Status = model.StatusError
		f.Error = err.Error()
		return f
	}

	subs, err := parseCrtShSubdomains(body, domain)
	if err != nil {
		f.Status = model.StatusError
		f.Error = err.Error()
		return f
	}

	if len(subs) == 0 {
		return f
	}

	capped := subs
	if len(capped) > 50 {
		capped = subs[:50]
	}

	f.Status = model.StatusFound
	f.Confidence = model.ConfidenceHigh
	f.Metadata = map[string]any{
		"subdomains_count": len(subs),
		"subdomains":       capped,
	}
	return f
}

func parseCrtShSubdomains(body []byte, domain string) ([]string, error) {
	var rows []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, err
	}

	seen := map[string]bool{}
	var subs []string
	suffix := "." + domain
	for _, r := range rows {
		for _, line := range strings.Split(r.NameValue, "\n") {
			host := strings.ToLower(strings.TrimSpace(line))
			host = strings.TrimPrefix(host, "*.")
			if host == "" || host == domain || strings.Contains(host, " ") {
				continue
			}
			if strings.HasSuffix(host, suffix) && !seen[host] {
				seen[host] = true
				subs = append(subs, host)
			}
		}
	}
	sort.Strings(subs)
	return subs, nil
}

func (c *DomainCollector) collectRDAP(ctx context.Context, domain string) model.Finding {
	queryURL := fmt.Sprintf(c.RDAPURLFmt, url.PathEscape(domain))
	f := model.Finding{
		Source:    "rdap_whois",
		Category:  "whois",
		URLOrPath: queryURL,
		Status:    model.StatusNotFound,
		CheckedAt: time.Now().UTC(),
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, queryURL, nil)
	if err != nil {
		f.Status = model.StatusError
		f.Error = err.Error()
		return f
	}
	req.Header.Set("User-Agent", defaultUserAgent)
	req.Header.Set("Accept", "application/rdap+json, application/json")

	resp, err := c.Client.Do(req)
	if err != nil {
		f.Status = model.StatusError
		f.Error = err.Error()
		return f
	}
	defer resp.Body.Close()

	f.HTTPStatus = resp.StatusCode
	if resp.StatusCode != http.StatusOK {
		return f
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		f.Status = model.StatusError
		f.Error = err.Error()
		return f
	}

	meta := parseRDAP(body)
	if len(meta) == 0 {
		return f
	}

	f.Status = model.StatusFound
	f.Confidence = model.ConfidenceHigh
	f.Metadata = meta
	return f
}

func parseRDAP(body []byte) map[string]any {
	var raw struct {
		LDHName string   `json:"ldhName"`
		Status  []string `json:"status"`
		Events  []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
		Entities []struct {
			Roles      []string `json:"roles"`
			VCardArray []any    `json:"vcardArray"`
		} `json:"entities"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil
	}

	meta := map[string]any{}
	for _, ev := range raw.Events {
		dateOnly := ev.Date
		if len(dateOnly) >= 10 {
			dateOnly = dateOnly[:10]
		}
		switch strings.ToLower(ev.Action) {
		case "registration":
			meta["created_at"] = dateOnly
		case "expiration":
			meta["expires_at"] = dateOnly
		}
	}
	for _, ent := range raw.Entities {
		for _, role := range ent.Roles {
			if strings.EqualFold(role, "registrar") {
				if fn := extractVCardFN(ent.VCardArray); fn != "" {
					meta["registrar"] = fn
				}
			}
		}
	}
	if len(raw.Status) > 0 {
		meta["domain_status"] = strings.Join(raw.Status, ", ")
	}
	return meta
}

func extractVCardFN(vcard []any) string {
	if len(vcard) < 2 {
		return ""
	}
	props, ok := vcard[1].([]any)
	if !ok {
		return ""
	}
	for _, item := range props {
		arr, ok := item.([]any)
		if !ok || len(arr) < 4 {
			continue
		}
		if name, ok := arr[0].(string); ok && strings.EqualFold(name, "fn") {
			if val, ok := arr[3].(string); ok {
				return strings.TrimSpace(val)
			}
		}
	}
	return ""
}

func (c *DomainCollector) fetchSmallText(ctx context.Context, targetURL string) (string, bool) {
	reqCtx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", false
	}
	req.Header.Set("User-Agent", defaultUserAgent)

	resp, err := c.Client.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if err != nil {
		return "", false
	}
	return string(body), true
}
