package tokens

import (
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"regexp"
)

func MailChimpAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("MailChimp - Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceMedium)
	pattern.AddKeywords("-us")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("[0-9a-f]{32}-us[0-9]{1,2}"), 0)
	return pattern
}
