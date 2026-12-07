package repair

import "time"

// Status describes the health/repair state of the inspected file.
type Status string

const (
	StatusHealthy       Status = "healthy"
	StatusCorrupted     Status = "corrupted"
	StatusRepaired      Status = "repaired"
	StatusUnrecoverable Status = "unrecoverable"
)

// FixReport is the structured JSON contract emitted by file-fix.
type FixReport struct {
	Tool           string    `json:"tool"`
	Version        string    `json:"version"`
	Mode           string    `json:"mode"` // inspect | repair
	StartedAt      time.Time `json:"started_at"`
	DurationMs     int64     `json:"duration_ms"`
	InputPath      string    `json:"input_path"`
	OutputPath     string    `json:"output_path,omitempty"`
	DetectedFormat string    `json:"detected_format"`
	Status         Status    `json:"status"`
	OriginalSize   int       `json:"original_size"`
	RepairedSize   int       `json:"repaired_size,omitempty"`
	OriginalSHA256 string    `json:"original_sha256"`
	RepairedSHA256 string    `json:"repaired_sha256,omitempty"`
	Issues         []string  `json:"issues"`
	Actions        []string  `json:"actions"`
	TrailingBytes  int       `json:"trailing_bytes,omitempty"`
	Notes          []string  `json:"notes,omitempty"`
}
