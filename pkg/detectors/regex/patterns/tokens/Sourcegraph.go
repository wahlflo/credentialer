package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// SourcegraphAccessToken detects tokens of the format `sgp_(?:(?:[a-fA-F0-9]{16}|local)_)?[a-fA-F0-9]{40}`.
func SourcegraphAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Sourcegraph - Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("sgp_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`sgp_(?:(?:[a-fA-F0-9]{16}|local)_)?[a-fA-F0-9]{40}`), 0)
	return pattern
}

// SourcegraphCodyGatewayKey detects tokens of the format `slk_[a-f0-9]{64}`.
func SourcegraphCodyGatewayKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Sourcegraph - Cody Gateway Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("slk_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`slk_[a-f0-9]{64}`), 0)
	return pattern
}
