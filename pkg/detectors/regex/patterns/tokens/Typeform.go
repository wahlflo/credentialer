package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// TypeformPersonalAccessToken detects tokens of the format `tfp_[a-zA-Z0-9_]{40,59}`.
func TypeformPersonalAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Typeform - Personal Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("tfp_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`tfp_[a-zA-Z0-9_]{40,59}`), 0)
	return pattern
}
