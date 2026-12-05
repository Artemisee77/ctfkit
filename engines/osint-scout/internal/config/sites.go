package config

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// SitesConfig represents the parsed templates/osint/sites.yaml file.
type SitesConfig struct {
	Sites            []SiteDefinition `yaml:"sites"`
	ManualPivotSites []ManualSite     `yaml:"manual_pivot_sites"`
}

// SiteDefinition describes how to probe a single public platform.
type SiteDefinition struct {
	Name            string            `yaml:"name" json:"name"`
	Category        string            `yaml:"category" json:"category"`
	URL             string            `yaml:"url" json:"url"`
	ProbeURL        string            `yaml:"probe_url,omitempty" json:"probe_url,omitempty"`
	Method          string            `yaml:"method" json:"method"` // json_api | og_meta | body_contains | status_code
	ExistsStatus    int               `yaml:"exists_status" json:"exists_status"`
	NotFoundStatus  int               `yaml:"not_found_status" json:"not_found_status"`
	JSONArrayFirst  bool              `yaml:"json_array_first,omitempty" json:"json_array_first,omitempty"`
	NotFoundStrings []string          `yaml:"not_found_strings,omitempty" json:"not_found_strings,omitempty"`
	Extract         map[string]string `yaml:"extract,omitempty" json:"extract,omitempty"`
}

// ManualSite represents a login-walled platform provided only as a manual link.
type ManualSite struct {
	Name     string `yaml:"name" json:"name"`
	Category string `yaml:"category" json:"category"`
	URL      string `yaml:"url" json:"url"`
}

// EffectiveProbeURL returns probe_url if set, otherwise falls back to url.
func (s SiteDefinition) EffectiveProbeURL() string {
	if strings.TrimSpace(s.ProbeURL) != "" {
		return s.ProbeURL
	}
	return s.URL
}

// LoadSites reads and validates a YAML site definitions file.
func LoadSites(path string) (*SitesConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read sites config %q: %w", path, err)
	}

	var cfg SitesConfig
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse sites yaml %q: %w", path, err)
	}

	if len(cfg.Sites) == 0 {
		return nil, fmt.Errorf("sites config %q contains no site definitions", path)
	}

	for i := range cfg.Sites {
		s := &cfg.Sites[i]
		if strings.TrimSpace(s.Name) == "" {
			return nil, fmt.Errorf("site at index %d is missing a name", i)
		}
		if strings.TrimSpace(s.URL) == "" {
			return nil, fmt.Errorf("site %q is missing a url", s.Name)
		}
		if s.ExistsStatus == 0 {
			s.ExistsStatus = 200
		}
		if s.NotFoundStatus == 0 {
			s.NotFoundStatus = 404
		}
		if s.Method == "" {
			s.Method = "status_code"
		}
		switch s.Method {
		case "json_api", "og_meta", "body_contains", "status_code":
		default:
			return nil, fmt.Errorf("site %q has unsupported method %q", s.Name, s.Method)
		}
	}

	return &cfg, nil
}

// FilterByCategory returns sites matching category (case-insensitive).
// Passing "" or "all" returns all sites.
func (c *SitesConfig) FilterByCategory(category string) []SiteDefinition {
	cat := strings.ToLower(strings.TrimSpace(category))
	if cat == "" || cat == "all" {
		return c.Sites
	}
	var out []SiteDefinition
	for _, s := range c.Sites {
		if strings.ToLower(s.Category) == cat {
			out = append(out, s)
		}
	}
	return out
}
