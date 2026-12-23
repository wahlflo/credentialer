package tokens

import (
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"regexp"
)

func MailgunAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Mailgun - Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceMedium)
	pattern.AddKeywords("key-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("key-[0-9a-zA-Z]{32}"), 0)
	return pattern
}
