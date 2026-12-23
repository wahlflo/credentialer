package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func SentryOrganizationToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Sentry - Organization Auth Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("sntrys_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("sntrys_[a-zA-Z0-9+/=_]{60,}"), 0)
	return pattern
}

func SentryUserToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Sentry - User Auth Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("sntryu_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("sntryu_[a-f0-9]{64}"), 0)
	return pattern
}
