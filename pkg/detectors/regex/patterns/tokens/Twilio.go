package tokens

import (
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"regexp"
)

func TwilioAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Twilio - API Key", interfaces.FindingPriorityHigh)
	pattern.AddRegexPattern(regexp.MustCompile("(?m)(\\W|^)(SK[0-9a-fA-F]{32})(\\W|$)"), 2)
	return pattern
}
