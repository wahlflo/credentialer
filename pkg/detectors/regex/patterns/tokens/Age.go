package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func AgeSecretKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("age - Encryption Secret Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("age-secret-key-1", "age-secret-key-pq-1")
	// Bech32 with HRP "AGE-SECRET-KEY-" (X25519) or "AGE-SECRET-KEY-PQ-" (post-quantum, age >= 1.3),
	// 32 bytes = 52 characters + 6 characters checksum, see https://c2sp.org/age
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("AGE-SECRET-KEY-(?:PQ-)?1[023456789ACDEFGHJKLMNPQRSTUVWXYZ]{58}"), 0)
	return pattern
}
