package tokens

import (
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"regexp"
)

func StripeApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Stripe - API Key", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("sk_live_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("sk_live_[0-9a-zA-Z]{24,247}"), 0)
	return pattern
}
