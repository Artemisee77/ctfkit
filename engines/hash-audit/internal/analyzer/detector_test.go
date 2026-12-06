package analyzer

import "testing"

func TestAnalyzeHashFormatsAndRatings(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		wantAlgo string
		wantRate Rating
		salted   bool
	}{
		{
			name:     "argon2id strong",
			input:    "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
			wantAlgo: "argon2id",
			wantRate: RatingStrong,
			salted:   true,
		},
		{
			name:     "argon2id low memory",
			input:    "$argon2id$v=19$m=4096,t=1,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
			wantAlgo: "argon2id",
			wantRate: RatingAcceptable,
			salted:   true,
		},
		{
			name:     "bcrypt cost 12 strong",
			input:    "$2b$12$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
			wantAlgo: "bcrypt ($2b$)",
			wantRate: RatingStrong,
			salted:   true,
		},
		{
			name:     "bcrypt cost 06 weak",
			input:    "$2a$06$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
			wantAlgo: "bcrypt ($2a$)",
			wantRate: RatingWeak,
			salted:   true,
		},
		{
			name:     "django pbkdf2 acceptable",
			input:    "pbkdf2_sha256$600000$saltsalt$abcdef1234567890",
			wantAlgo: "PBKDF2-HMAC-SHA256",
			wantRate: RatingAcceptable,
			salted:   true,
		},
		{
			name:     "raw md5 critical",
			input:    "5d41402abc4b2a76b9719d911017c592",
			wantAlgo: "MD5",
			wantRate: RatingCritical,
			salted:   false,
		},
		{
			name:     "raw sha256 critical",
			input:    "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
			wantAlgo: "SHA-256",
			wantRate: RatingCritical,
			salted:   false,
		},
		{
			name:     "sha512crypt weak",
			input:    "$6$saltsalt$abcdefghijklmnop",
			wantAlgo: "sha512crypt ($6$)",
			wantRate: RatingWeak,
			salted:   true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := AnalyzeHash(tc.input)
			if got.PrimaryAlgorithm != tc.wantAlgo {
				t.Errorf("PrimaryAlgorithm = %q, want %q", got.PrimaryAlgorithm, tc.wantAlgo)
			}
			if got.Rating != tc.wantRate {
				t.Errorf("Rating = %q, want %q", got.Rating, tc.wantRate)
			}
			if got.Salted != tc.salted {
				t.Errorf("Salted = %v, want %v", got.Salted, tc.salted)
			}
		})
	}
}
