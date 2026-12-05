package collector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Artemisee77/ctfkit/engines/osint-scout/internal/config"
	"github.com/Artemisee77/ctfkit/engines/osint-scout/internal/model"
)

func TestUsernameCollectorModes(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/alice", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"name":"Alice","bio":"CTF player @alice_sec https://alice.example.com","blog":"alice.example.com"}`))
	})
	mux.HandleFunc("/og/alice", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><head><meta property="og:title" content="Alice Channel"><meta property="og:description" content="Contact: alice@example.com"></head></html>`))
	})
	mux.HandleFunc("/soft404/alice", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body>Page Not Found</body></html>`))
	})
	mux.HandleFunc("/missing/alice", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	sites := []config.SiteDefinition{
		{
			Name:           "mock_json",
			Category:       "developer",
			URL:            srv.URL + "/profile/{username}",
			ProbeURL:       srv.URL + "/api/{username}",
			Method:         "json_api",
			ExistsStatus:   200,
			NotFoundStatus: 404,
			Extract: map[string]string{
				"display_name": "name",
				"bio":          "bio",
				"website":      "blog",
			},
		},
		{
			Name:           "mock_og",
			Category:       "social",
			URL:            srv.URL + "/og/{username}",
			Method:         "og_meta",
			ExistsStatus:   200,
			NotFoundStatus: 404,
		},
		{
			Name:            "mock_soft404",
			Category:        "social",
			URL:             srv.URL + "/soft404/{username}",
			Method:          "og_meta",
			ExistsStatus:    200,
			NotFoundStatus:  404,
			NotFoundStrings: []string{"Page Not Found"},
		},
		{
			Name:           "mock_404",
			Category:       "developer",
			URL:            srv.URL + "/missing/{username}",
			Method:         "status_code",
			ExistsStatus:   200,
			NotFoundStatus: 404,
		},
	}

	col := NewUsernameCollector(4, 3*time.Second)
	findings := col.Scan(context.Background(), "alice", sites)

	if len(findings) != 4 {
		t.Fatalf("expected 4 findings, got %d", len(findings))
	}

	if findings[0].Status != model.StatusFound || findings[0].Confidence != model.ConfidenceHigh {
		t.Errorf("mock_json unexpected result: %+v", findings[0])
	}
	if findings[0].Metadata["display_name"] != "Alice" {
		t.Errorf("expected display_name=Alice, got %v", findings[0].Metadata["display_name"])
	}

	if findings[1].Status != model.StatusFound || findings[1].Metadata["display_name"] != "Alice Channel" {
		t.Errorf("mock_og unexpected result: %+v", findings[1])
	}

	if findings[2].Status != model.StatusNotFound {
		t.Errorf("mock_soft404 should be not_found, got %s", findings[2].Status)
	}

	if findings[3].Status != model.StatusNotFound {
		t.Errorf("mock_404 should be not_found, got %s", findings[3].Status)
	}
}
