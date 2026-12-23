package tokens

import (
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"regexp"
)

func StripeApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Stripe - API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("sk_live_", "sk_org_live_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("sk_live_[0-9a-zA-Z]{24,247}"), 0)
	// organization keys, see https://docs.stripe.com/keys
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("sk_org_live_[0-9a-zA-Z]{24,243}"), 0)
	return pattern
}

func StripeRestrictedApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Stripe - Restricted API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("rk_live_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("rk_live_[0-9a-zA-Z]{24,247}"), 0)
	return pattern
}

func StripeWebhookSigningSecret() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Stripe - Webhook Signing Secret", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("whsec_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("whsec_[a-zA-Z0-9]{32,}"), 0)
	return pattern
}
