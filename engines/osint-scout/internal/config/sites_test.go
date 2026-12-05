package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadSitesDefaultTemplate(t *testing.T) {
	path := filepath.Join("..", "..", "..", "..", "templates", "osint", "sites.yaml")
	cfg, err := LoadSites(path)
	if err != nil {
		t.Fatalf("LoadSites failed: %v", err)
	}
	if len(cfg.Sites) < 10 {
		t.Fatalf("expected at least 10 sites, got %d", len(cfg.Sites))
	}
	if len(cfg.ManualPivotSites) == 0 {
		t.Fatalf("expected manual_pivot_sites to be populated")
	}

	devSites := cfg.FilterByCategory("developer")
	if len(devSites) == 0 {
		t.Fatalf("expected developer category sites")
	}
	for _, s := range devSites {
		if s.Category != "developer" {
			t.Errorf("unexpected category %q for site %q", s.Category, s.Name)
		}
	}
}

func TestLoadSitesValidationError(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "bad.yaml")
	content := `sites:
  - name: badsite
    url: "https://example.com/{username}"
    method: invalid_method
`
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSites(tmp); err == nil {
		t.Fatalf("expected error for unsupported method, got nil")
	}
}
