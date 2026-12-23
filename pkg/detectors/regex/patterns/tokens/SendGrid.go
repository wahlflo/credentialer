package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func SendGridApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("SendGrid - API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("sg.")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("SG\\.[a-zA-Z0-9_-]{22}\\.[a-zA-Z0-9_-]{43,}"), 0)
	return pattern
}
