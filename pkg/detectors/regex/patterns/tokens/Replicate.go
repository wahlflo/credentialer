package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// ReplicateApiToken detects tokens of the format `r8_[0-9A-Za-z_-]{37}`.
// The prefix is short, therefore the exact length is required.
func ReplicateApiToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Replicate - API Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("r8_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`r8_[0-9A-Za-z_-]{37}`), 0)
	return pattern
}
