package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// RootlyApiKey detects tokens of the format `rootly_[a-f0-9]{64}`.
func RootlyApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Rootly - API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("rootly_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`rootly_[a-f0-9]{64}`), 0)
	return pattern
}
