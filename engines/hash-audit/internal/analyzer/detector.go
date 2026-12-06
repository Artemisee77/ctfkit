package analyzer

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	hexRe    = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	bcryptRe = regexp.MustCompile(`^\$(2[abxy])\$(\d{2})\$([./A-Za-z0-9]{53})$`)
)

const owaspModernRec = "Use Argon2id (m>=19456 KiB, t>=2, p=1) or bcrypt (cost>=12)."

// BuildReport evaluates a slice of raw hash strings and builds a structured AuditReport.
func BuildReport(version string, samples []string) AuditReport {
	summary := map[string]int{
		string(RatingStrong):     0,
		string(RatingAcceptable): 0,
		string(RatingWeak):       0,
		string(RatingCritical):   0,
		string(RatingUnknown):    0,
	}

	items := make([]HashItem, 0, len(samples))
	for _, raw := range samples {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		item := AnalyzeHash(trimmed)
		summary[string(item.Rating)]++
		items = append(items, item)
	}

	return AuditReport{
		Tool:      "hash-audit",
		Version:   version,
		StartedAt: time.Now().UTC(),
		Total:     len(items),
		Summary:   summary,
		Items:     items,
	}
}

// AnalyzeHash inspects a single hash sample, identifies its format, and evaluates OWASP compliance.
func AnalyzeHash(raw string) HashItem {
	s := strings.TrimSpace(raw)
	preview := s
	if len(preview) > 28 {
		preview = preview[:25] + "..."
	}

	item := HashItem{
		InputPreview: preview,
		Length:       len(s),
	}

	// 1. Argon2 PHC format: $argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>
	if strings.HasPrefix(s, "$argon2") {
		return analyzeArgon2(s, item)
	}

	// 2. bcrypt MCF: $2a$, $2b$, $2y$, $2x$
	if m := bcryptRe.FindStringSubmatch(s); m != nil {
		return analyzeBcrypt(m[1], m[2], item)
	}

	// 3. scrypt MCF / PHC: $scrypt$... or $7$...
	if strings.HasPrefix(s, "$scrypt$") || strings.HasPrefix(s, "$7$") {
		item.Encoding = "MCF ($scrypt$)"
		item.PrimaryAlgorithm = "scrypt"
		item.Candidates = []string{"scrypt"}
		item.Salted = true
		item.Rating = RatingStrong
		item.Findings = []string{"Memory-hard salted password hashing scheme"}
		item.Recommendation = "Ensure N >= 2^16 (65536), r=8, p=1 per OWASP guidance."
		return item
	}

	// 4. yescrypt ($y$)
	if strings.HasPrefix(s, "$y$") {
		item.Encoding = "MCF ($y$)"
		item.PrimaryAlgorithm = "yescrypt"
		item.Candidates = []string{"yescrypt"}
		item.Salted = true
		item.Rating = RatingStrong
		item.Findings = []string{"Modern memory-hard Unix crypt scheme (yescrypt)"}
		item.Recommendation = "Keep default modern Linux shadow parameters."
		return item
	}

	// 5. PBKDF2 (PHC $pbkdf2-sha256$... or Django pbkdf2_sha256$<iter>$<salt>$<hash>)
	if strings.HasPrefix(s, "pbkdf2_") || strings.HasPrefix(s, "$pbkdf2") {
		return analyzePBKDF2(s, item)
	}

	// 6. Unix Crypt ($6$ SHA-512, $5$ SHA-256, $1$ MD5, $apr1$)
	if strings.HasPrefix(s, "$6$") || strings.HasPrefix(s, "$5$") || strings.HasPrefix(s, "$1$") || strings.HasPrefix(s, "$apr1$") {
		return analyzeUnixCrypt(s, item)
	}

	// 7. MySQL 4.1+ (* + 40 hex chars)
	if len(s) == 41 && s[0] == '*' && hexRe.MatchString(s[1:]) {
		item.Encoding = "MySQL Hex (*SHA1(SHA1(pass)))"
		item.PrimaryAlgorithm = "MySQL 4.1+ (Double SHA-1)"
		item.Candidates = []string{"MySQL 4.1+"}
		item.Salted = false
		item.Rating = RatingCritical
		item.Findings = []string{"Unsalted double SHA-1 digest; deprecated in modern MySQL"}
		item.Recommendation = "Migrate MySQL accounts to caching_sha2_password."
		return item
	}

	// 8. Raw Hex Digests
	if hexRe.MatchString(s) {
		return analyzeRawHex(s, item)
	}

	// Fallback: Unknown format
	item.Encoding = "unknown"
	item.PrimaryAlgorithm = "Unknown / Custom Format"
	item.Candidates = []string{}
	item.Salted = false
	item.Rating = RatingUnknown
	item.Findings = []string{"String does not match known PHC, MCF, or standard hex digest lengths"}
	item.Recommendation = "Verify whether input is encoded (e.g., Base64/JWT) rather than a password hash."
	return item
}

func analyzeArgon2(s string, item HashItem) HashItem {
	parts := strings.Split(s, "$")
	// Expected: ["", "argon2id", "v=19", "m=65536,t=3,p=4", "<salt>", "<hash>"]
	variant := "Argon2"
	if len(parts) > 1 {
		variant = parts[1]
	}
	item.Encoding = "PHC ($" + variant + "$)"
	item.PrimaryAlgorithm = variant
	item.Candidates = []string{variant}
	item.Salted = len(parts) >= 5 && parts[4] != ""

	params := map[string]any{}
	var memKiB, iterations, parallelism, version int

	for _, part := range parts {
		if strings.HasPrefix(part, "v=") {
			version, _ = strconv.Atoi(strings.TrimPrefix(part, "v="))
			if version > 0 {
				params["version"] = version
			}
		} else if strings.Contains(part, "m=") {
			for _, kv := range strings.Split(part, ",") {
				kvParts := strings.SplitN(kv, "=", 2)
				if len(kvParts) != 2 {
					continue
				}
				val, err := strconv.Atoi(kvParts[1])
				if err != nil {
					continue
				}
				switch kvParts[0] {
				case "m":
					memKiB = val
					params["memory_kib"] = val
				case "t":
					iterations = val
					params["iterations"] = val
				case "p":
					parallelism = val
					params["parallelism"] = val
				}
			}
		}
	}
	if len(params) > 0 {
		item.Parameters = params
	}

	if variant != "argon2id" {
		item.Rating = RatingAcceptable
		item.Findings = []string{fmt.Sprintf("Uses %s instead of hybrid argon2id", variant)}
		item.Recommendation = "Prefer argon2id over argon2i/argon2d for balanced side-channel and GPU resistance."
		return item
	}

	// OWASP minimum baseline examples: m=19456 KiB (19 MiB), t=2, p=1 (or higher memory with t>=1)
	if memKiB >= 19456 && iterations >= 2 || memKiB >= 47104 && iterations >= 1 {
		item.Rating = RatingStrong
		item.Findings = []string{fmt.Sprintf("Meets OWASP Argon2id baseline (m=%d KiB, t=%d, p=%d)", memKiB, iterations, parallelism)}
		item.Recommendation = "Configuration meets OWASP recommendations."
	} else {
		item.Rating = RatingAcceptable
		item.Findings = []string{fmt.Sprintf("Argon2id parameters below OWASP recommended minimum (m=%d KiB, t=%d)", memKiB, iterations)}
		item.Recommendation = "Increase Argon2id parameters to at least m=19456 KiB (19 MiB), t=2, p=1."
	}
	return item
}

func analyzeBcrypt(prefix, costStr string, item HashItem) HashItem {
	cost, _ := strconv.Atoi(costStr)
	item.Encoding = fmt.Sprintf("MCF ($%s$)", prefix)
	item.PrimaryAlgorithm = fmt.Sprintf("bcrypt ($%s$)", prefix)
	item.Candidates = []string{"bcrypt"}
	item.Salted = true
	item.Parameters = map[string]any{
		"variant": prefix,
		"cost":    cost,
	}

	if prefix == "2x" || prefix == "2a" {
		item.Findings = append(item.Findings, fmt.Sprintf("Legacy bcrypt prefix $%s$; prefer $2b$", prefix))
	}

	switch {
	case cost >= 12:
		item.Rating = RatingStrong
		item.Findings = append(item.Findings, fmt.Sprintf("Strong bcrypt work factor (cost=%d)", cost))
		item.Recommendation = "Meets modern bcrypt work factor (>= 12). Note 72-byte input truncation limit."
	case cost >= 10:
		item.Rating = RatingAcceptable
		item.Findings = append(item.Findings, fmt.Sprintf("Meets OWASP minimum bcrypt cost (%d), though 12+ is preferred", cost))
		item.Recommendation = "Consider raising bcrypt cost to 12+ if latency budget allows, or migrate to Argon2id."
	default:
		item.Rating = RatingWeak
		item.Findings = append(item.Findings, fmt.Sprintf("Low bcrypt work factor (cost=%d < 10)", cost))
		item.Recommendation = "Increase bcrypt cost to at least 10 (preferably 12+) per OWASP guidelines."
	}
	return item
}

func analyzePBKDF2(s string, item HashItem) HashItem {
	item.Encoding = "PBKDF2 Modular"
	item.PrimaryAlgorithm = "PBKDF2"
	item.Candidates = []string{"PBKDF2-HMAC-SHA256", "PBKDF2-HMAC-SHA512"}
	item.Salted = true

	var iterations int
	algo := "sha256"
	// Django format: pbkdf2_sha256$600000$<salt>$<hash>
	if strings.HasPrefix(s, "pbkdf2_") {
		parts := strings.Split(s, "$")
		if len(parts) >= 2 {
			algo = strings.TrimPrefix(parts[0], "pbkdf2_")
			iterations, _ = strconv.Atoi(parts[1])
		}
		item.PrimaryAlgorithm = "PBKDF2-HMAC-" + strings.ToUpper(algo)
	} else {
		// PHC format: $pbkdf2-sha256$600000$<salt>$<hash> or rounds=...
		parts := strings.Split(s, "$")
		if len(parts) >= 3 {
			if strings.Contains(parts[1], "sha512") {
				algo = "sha512"
			}
			rStr := strings.TrimPrefix(parts[2], "rounds=")
			iterations, _ = strconv.Atoi(rStr)
		}
		item.PrimaryAlgorithm = "PBKDF2-HMAC-" + strings.ToUpper(algo)
	}

	if iterations > 0 {
		item.Parameters = map[string]any{"iterations": iterations, "prf": algo}
	}

	minOWASP := 600000
	if algo == "sha512" {
		minOWASP = 210000
	}
	if algo == "sha1" {
		minOWASP = 1300000
	}

	if iterations >= minOWASP {
		item.Rating = RatingAcceptable
		item.Findings = []string{fmt.Sprintf("PBKDF2 iterations (%d) meet OWASP threshold (>= %d), though not memory-hard", iterations, minOWASP)}
		item.Recommendation = "Acceptable for FIPS environments; prefer Argon2id when FIPS is not required."
	} else {
		item.Rating = RatingWeak
		item.Findings = []string{fmt.Sprintf("PBKDF2 iterations (%d) below OWASP threshold (%d for %s)", iterations, minOWASP, strings.ToUpper(algo))}
		item.Recommendation = fmt.Sprintf("Raise PBKDF2-%s iterations to >= %d or migrate to Argon2id.", strings.ToUpper(algo), minOWASP)
	}
	return item
}

func analyzeUnixCrypt(s string, item HashItem) HashItem {
	item.Salted = true
	switch {
	case strings.HasPrefix(s, "$6$"):
		item.Encoding = "MCF ($6$)"
		item.PrimaryAlgorithm = "sha512crypt ($6$)"
		item.Candidates = []string{"sha512crypt"}
		item.Rating = RatingWeak
		item.Findings = []string{"Salted iterated SHA-512, but not memory-hard against GPU parallelism"}
		item.Recommendation = "Upgrade to yescrypt ($y$), Argon2id, or bcrypt."
	case strings.HasPrefix(s, "$5$"):
		item.Encoding = "MCF ($5$)"
		item.PrimaryAlgorithm = "sha256crypt ($5$)"
		item.Candidates = []string{"sha256crypt"}
		item.Rating = RatingWeak
		item.Findings = []string{"Legacy sha256crypt; lacks memory-hardness"}
		item.Recommendation = owaspModernRec
	default:
		item.Encoding = "MCF ($1$ / $apr1$)"
		item.PrimaryAlgorithm = "md5crypt"
		item.Candidates = []string{"md5crypt", "Apache APR1-MD5"}
		item.Rating = RatingCritical
		item.Findings = []string{"Obsolete MD5-based crypt format"}
		item.Recommendation = owaspModernRec
	}
	return item
}

func analyzeRawHex(s string, item HashItem) HashItem {
	item.Encoding = "hex"
	item.Salted = false
	item.Parameters = map[string]any{"bits": len(s) * 4}

	switch len(s) {
	case 32:
		item.PrimaryAlgorithm = "MD5"
		item.Candidates = []string{"MD5", "NTLM", "MD4", "LM"}
		item.Rating = RatingCritical
		item.Findings = []string{"128-bit raw unsalted digest; collision-broken and vulnerable to precomputed lookup tables"}
		item.Recommendation = owaspModernRec
	case 40:
		item.PrimaryAlgorithm = "SHA-1"
		item.Candidates = []string{"SHA-1", "RIPEMD-160"}
		item.Rating = RatingCritical
		item.Findings = []string{"160-bit raw unsalted digest; deprecated and vulnerable to fast parallel computation"}
		item.Recommendation = owaspModernRec
	case 56:
		item.PrimaryAlgorithm = "SHA-224"
		item.Candidates = []string{"SHA-224", "SHA3-224"}
		item.Rating = RatingCritical
		item.Findings = []string{"224-bit raw unsalted fast cryptographic hash (unsafe for password storage)"}
		item.Recommendation = owaspModernRec
	case 64:
		item.PrimaryAlgorithm = "SHA-256"
		item.Candidates = []string{"SHA-256", "SHA3-256", "BLAKE2s-256"}
		item.Rating = RatingCritical
		item.Findings = []string{"256-bit raw unsalted fast digest (safe for file integrity/HMAC, unsafe for direct password storage)"}
		item.Recommendation = "If used for passwords, replace with " + owaspModernRec + " If used for file checksums, SHA-256 is appropriate."
	case 96:
		item.PrimaryAlgorithm = "SHA-384"
		item.Candidates = []string{"SHA-384", "SHA3-384"}
		item.Rating = RatingCritical
		item.Findings = []string{"384-bit raw unsalted fast digest (unsafe for direct password storage)"}
		item.Recommendation = owaspModernRec
	case 128:
		item.PrimaryAlgorithm = "SHA-512"
		item.Candidates = []string{"SHA-512", "SHA3-512", "BLAKE2b-512", "Whirlpool"}
		item.Rating = RatingCritical
		item.Findings = []string{"512-bit raw unsalted fast digest (unsafe for direct password storage)"}
		item.Recommendation = owaspModernRec
	default:
		item.PrimaryAlgorithm = fmt.Sprintf("Hex String (%d chars)", len(s))
		item.Candidates = []string{}
		item.Rating = RatingUnknown
		item.Findings = []string{"Hexadecimal string with non-standard digest length"}
		item.Recommendation = "Check whether this is hex-encoded data, a token, or truncated hash."
	}
	return item
}
