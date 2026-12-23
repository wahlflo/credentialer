package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// GitBookApiToken detects tokens of the format `gb_api_[A-Za-z0-9]{40}`.
func GitBookApiToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("GitBook - API Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("gb_api_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`gb_api_[A-Za-z0-9]{40}`), 0)
	return pattern
}
