package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// SonarCloudToken detects tokens of the format `sqco_[a-zA-Z0-9]{59}`.
func SonarCloudToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("SonarCloud - Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("sqco_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`sqco_[a-zA-Z0-9]{59}`), 0)
	return pattern
}
