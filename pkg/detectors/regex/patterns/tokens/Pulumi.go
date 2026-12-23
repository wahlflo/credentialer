package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// PulumiAccessToken detects tokens of the format `pul-[a-f0-9]{40}`.
func PulumiAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Pulumi - Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("pul-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`pul-[a-f0-9]{40}`), 0)
	return pattern
}
