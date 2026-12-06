package analyzer

import "time"

// Rating represents the OWASP password-storage security posture of a hash format.
type Rating string

const (
	RatingStrong     Rating = "STRONG"
	RatingAcceptable Rating = "ACCEPTABLE"
	RatingWeak       Rating = "WEAK"
	RatingCritical   Rating = "CRITICAL"
	RatingUnknown    Rating = "UNKNOWN"
)

// AuditReport is the top-level JSON output of hash-audit.
type AuditReport struct {
	Tool      string         `json:"tool"`
	Version   string         `json:"version"`
	StartedAt time.Time      `json:"started_at"`
	Total     int            `json:"total"`
	Summary   map[string]int `json:"summary"`
	Items     []HashItem     `json:"items"`
}

// HashItem describes the format identification and OWASP security evaluation of one hash string.
type HashItem struct {
	InputPreview     string         `json:"input_preview"`
	Length           int            `json:"length"`
	Encoding         string         `json:"encoding"`
	PrimaryAlgorithm string         `json:"primary_algorithm"`
	Candidates       []string       `json:"candidates"`
	Salted           bool           `json:"salted"`
	Parameters       map[string]any `json:"parameters,omitempty"`
	Rating           Rating         `json:"rating"`
	Findings         []string       `json:"findings"`
	Recommendation   string         `json:"recommendation"`
}
