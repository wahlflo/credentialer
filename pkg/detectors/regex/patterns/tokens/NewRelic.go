package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func NewRelicUserApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("New Relic - User API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("nrak-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("NRAK-[A-Z0-9]{27}"), 0)
	return pattern
}
