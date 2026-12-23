package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func NpmAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("npm - Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("npm_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("npm_[a-zA-Z0-9]{36}"), 0)
	// npm tokens use the same checksum format as classic GitHub tokens
	pattern.SetQualityCheck(qualityCheckGitHubChecksum)
	return pattern
}
