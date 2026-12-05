package model

import "time"

// Confidence indicates how reliable a finding is.
type Confidence string

const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

// Status represents the outcome of probing a single source or file.
type Status string

const (
	StatusFound    Status = "found"
	StatusNotFound Status = "not_found"
	StatusError    Status = "error"
)

// ScanReport is the top-level JSON contract emitted by osint-scout.
type ScanReport struct {
	Tool        string             `json:"tool"`
	Version     string             `json:"version"`
	Mode        string             `json:"mode"`
	Seed        string             `json:"seed"`
	StartedAt   time.Time          `json:"started_at"`
	DurationMs  int64              `json:"duration_ms"`
	Findings    []Finding          `json:"findings"`
	Pivots      []Pivot            `json:"pivots"`
	Edges       []Edge             `json:"edges"`
	ManualLinks []ManualPivotLink  `json:"manual_links,omitempty"`
	Errors      []string           `json:"errors,omitempty"`
}

// Finding represents a single discovered account, file metadata entry, or probe result.
type Finding struct {
	Source     string         `json:"source"`
	Category   string         `json:"category"`
	URLOrPath  string         `json:"url_or_path"`
	Status     Status         `json:"status"`
	Confidence Confidence     `json:"confidence"`
	HTTPStatus int            `json:"http_status,omitempty"`
	Metadata   map[string]any `json:"metadata,omitempty"`
	CheckedAt  time.Time      `json:"checked_at"`
	Error      string         `json:"error,omitempty"`
}

// Pivot represents a newly extracted entity discovered from findings.
type Pivot struct {
	Type       string            `json:"type"` // email, url, domain, handle, gps, author, software
	Value      string            `json:"value"`
	FromSource string            `json:"from_source"`
	Extra      map[string]string `json:"extra,omitempty"`
}

// Edge represents a directed relationship between two nodes for graph visualization.
type Edge struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Relation string `json:"relation"`
}

// ManualPivotLink represents a Tier-3 login-walled platform URL for manual analyst inspection.
type ManualPivotLink struct {
	Name     string `json:"name"`
	Category string `json:"category"`
	URL      string `json:"url"`
}
