package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// PostHogPersonalApiKey detects tokens of the format `phx_[a-zA-Z0-9_]{43,48}`.
func PostHogPersonalApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("PostHog - Personal API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("phx_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`phx_[a-zA-Z0-9_]{43,48}`), 0)
	return pattern
}
