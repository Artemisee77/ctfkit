package stego

import "time"

// StegoReport is the structured JSON contract emitted by stego-kit.
type StegoReport struct {
	Tool          string      `json:"tool"`
	Version       string      `json:"version"`
	StartedAt     time.Time   `json:"started_at"`
	DurationMs    int64       `json:"duration_ms"`
	InputPath     string      `json:"input_path"`
	Format        string      `json:"format"`
	FileSize      int         `json:"file_size"`
	SHA256        string      `json:"sha256"`
	TrailingBytes int         `json:"trailing_bytes"`
	CarvedCount   int         `json:"carved_count"`
	LSBHits       int         `json:"lsb_hits"`
	Findings      []Finding   `json:"findings"`
	FlagMatches   []FlagMatch `json:"flag_matches,omitempty"`
}

// Finding represents a single steganography, trailing-data, or file-carving discovery.
type Finding struct {
	Technique     string `json:"technique"` // trailing_eof | file_carving | lsb_extract
	Location      string `json:"location"`
	Format        string `json:"format,omitempty"`
	SizeBytes     int    `json:"size_bytes,omitempty"`
	Preview       string `json:"preview"`
	ExtractedPath string `json:"extracted_path,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
}

// FlagMatch highlights a regex flag pattern discovered in any stego/carving output.
type FlagMatch struct {
	Match     string `json:"match"`
	Technique string `json:"technique"`
	Location  string `json:"location"`
}
