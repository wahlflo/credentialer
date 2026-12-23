package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// ContentfulPersonalAccessToken detects tokens of the format `CFPAT-[a-zA-Z0-9_-]{43}`.
func ContentfulPersonalAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Contentful - Personal Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("CFPAT-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`CFPAT-[a-zA-Z0-9_-]{43}`), 0)
	return pattern
}
