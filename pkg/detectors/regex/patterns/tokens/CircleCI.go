package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// CircleCiPersonalApiToken detects tokens of the format `CCIPAT_[a-zA-Z0-9]{22}_[a-fA-F0-9]{40}`.
func CircleCiPersonalApiToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("CircleCI - Personal API Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("CCIPAT_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`CCIPAT_[a-zA-Z0-9]{22}_[a-fA-F0-9]{40}`), 0)
	return pattern
}
