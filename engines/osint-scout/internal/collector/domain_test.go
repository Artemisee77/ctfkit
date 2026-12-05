package collector

import (
	"net/http"
	"testing"
)

func TestNormalizeDomain(t *testing.T) {
	cases := map[string]string{
		"example.com":                        "example.com",
		"https://tandur.danipinion.my.id/a":  "tandur.danipinion.my.id",
		"HTTP://SUB.Example.ORG:8443/login":  "sub.example.org",
		"example.com.":                       "example.com",
	}
	for in, want := range cases {
		got, err := NormalizeDomain(in)
		if err != nil {
			t.Errorf("NormalizeDomain(%q) error: %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("NormalizeDomain(%q) = %q, want %q", in, got, want)
		}
	}

	if _, err := NormalizeDomain("notadomain"); err == nil {
		t.Errorf("expected error for invalid domain without dot")
	}
}

func TestAnalyzeEmailSecurity(t *testing.T) {
	spf, dmarc, issues := analyzeEmailSecurity(
		[]string{"v=spf1 include:_spf.google.com ~all"},
		[]string{"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"},
	)
	if spf != "softfail (~all)" || dmarc != "strict (p=reject)" || len(issues) != 0 {
		t.Errorf("unexpected result: spf=%q dmarc=%q issues=%v", spf, dmarc, issues)
	}

	spf2, dmarc2, issues2 := analyzeEmailSecurity(nil, nil)
	if spf2 != "missing" || dmarc2 != "missing" || len(issues2) != 2 {
		t.Errorf("expected 2 issues for missing spf/dmarc, got spf=%q dmarc=%q issues=%v", spf2, dmarc2, issues2)
	}
}

func TestAuditSecurityHeaders(t *testing.T) {
	h := http.Header{}
	h.Set("Strict-Transport-Security", "max-age=31536000")
	h.Set("X-Content-Type-Options", "nosniff")

	present, missing := auditSecurityHeaders(h)
	if len(present) != 2 || len(missing) != 3 {
		t.Errorf("expected 2 present & 3 missing, got present=%v missing=%v", present, missing)
	}
}

func TestParseRobotsAndCrtShAndRDAP(t *testing.T) {
	robots := "User-agent: *\nDisallow: /admin\nDisallow: /backup/\nDisallow: /\n"
	paths := parseRobotsDisallow(robots)
	if len(paths) != 2 || paths[0] != "/admin" || paths[1] != "/backup/" {
		t.Errorf("unexpected disallow paths: %v", paths)
	}

	crtJSON := []byte(`[
		{"name_value":"*.example.com\napi.example.com"},
		{"name_value":"staging.example.com"},
		{"name_value":"api.example.com"}
	]`)
	subs, err := parseCrtShSubdomains(crtJSON, "example.com")
	if err != nil {
		t.Fatalf("parseCrtShSubdomains error: %v", err)
	}
	if len(subs) != 2 || subs[0] != "api.example.com" || subs[1] != "staging.example.com" {
		t.Errorf("unexpected subdomains: %v", subs)
	}

	rdapJSON := []byte(`{
		"ldhName":"example.com",
		"status":["client transfer prohibited"],
		"events":[
			{"eventAction":"registration","eventDate":"2020-01-15T00:00:00Z"},
			{"eventAction":"expiration","eventDate":"2028-01-15T00:00:00Z"}
		],
		"entities":[{
			"roles":["registrar"],
			"vcardArray":["vcard",[["fn",{},"text","Example Registrar Inc."]]]
		}]
	}`)
	meta := parseRDAP(rdapJSON)
	if meta["registrar"] != "Example Registrar Inc." || meta["created_at"] != "2020-01-15" || meta["expires_at"] != "2028-01-15" {
		t.Errorf("unexpected RDAP meta: %+v", meta)
	}
}
