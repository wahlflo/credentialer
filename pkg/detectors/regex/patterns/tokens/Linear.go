package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func LinearApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Linear - API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("lin_api_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("lin_api_[a-zA-Z0-9]{40}"), 0)
	return pattern
}
