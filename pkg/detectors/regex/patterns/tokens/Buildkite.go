package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// BuildkiteApiAccessToken detects tokens of the format `bkua_[a-z0-9]{40}`.
func BuildkiteApiAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Buildkite - API Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("bkua_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`bkua_[a-z0-9]{40}`), 0)
	return pattern
}
