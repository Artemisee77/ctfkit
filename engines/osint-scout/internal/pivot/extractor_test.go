package pivot

import (
	"testing"

	"github.com/Artemisee77/ctfkit/engines/osint-scout/internal/model"
)

func TestExtractPivotsAndEdges(t *testing.T) {
	findings := []model.Finding{
		{
			Source:     "github",
			Category:   "developer",
			Status:     model.StatusFound,
			Confidence: model.ConfidenceHigh,
			Metadata: map[string]any{
				"bio":     "Security researcher. Mail: sec@example.org | follow @other_handle",
				"website": "blog.example.org",
				"twitter": "alice_tw",
			},
		},
		{
			Source:     "photo.jpg",
			Category:   "file_metadata",
			Status:     model.StatusFound,
			Confidence: model.ConfidenceHigh,
			Metadata: map[string]any{
				"artist":      "Alice",
				"gps_coords":  "-6.200000, 106.845000",
				"gps_map_url": "https://www.openstreetmap.org/?mlat=-6.200000&mlon=106.845000",
			},
		},
		{
			Source: "missing_site",
			Status: model.StatusNotFound,
			Metadata: map[string]any{
				"bio": "should_be_ignored@example.com",
			},
		},
	}

	pivots, edges := Extract("alice", findings)

	has := func(typ, val string) bool {
		for _, p := range pivots {
			if p.Type == typ && p.Value == val {
				return true
			}
		}
		return false
	}

	if !has("email", "sec@example.org") {
		t.Errorf("missing email pivot")
	}
	if !has("domain", "blog.example.org") {
		t.Errorf("missing domain pivot")
	}
	if !has("handle", "@other_handle") || !has("handle", "@alice_tw") {
		t.Errorf("missing handle pivots: %+v", pivots)
	}
	if !has("gps", "-6.200000, 106.845000") {
		t.Errorf("missing gps pivot")
	}
	if !has("author", "Alice") {
		t.Errorf("missing author pivot")
	}
	if has("email", "should_be_ignored@example.com") {
		t.Errorf("not_found finding should not produce pivots")
	}
	if len(edges) < 4 {
		t.Errorf("expected at least 4 graph edges, got %d", len(edges))
	}
}
