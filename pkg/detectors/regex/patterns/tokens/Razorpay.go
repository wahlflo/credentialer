package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// RazorpayLiveKeyId detects tokens of the format `rzp_live_[A-Za-z0-9]{14}`.
// The key id is used in client side code, it is only critical together with the key secret.
func RazorpayLiveKeyId() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Razorpay - Live Key ID", interfaces.FindingSeverityLow, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("rzp_live_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`rzp_live_[A-Za-z0-9]{14}`), 0)
	return pattern
}
