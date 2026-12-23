package tokens

import (
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"regexp"
)

func TwilioAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Twilio - API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceMedium)
	pattern.AddKeywords("sk")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("SK[0-9a-fA-F]{32}"), 0)
	return pattern
}
