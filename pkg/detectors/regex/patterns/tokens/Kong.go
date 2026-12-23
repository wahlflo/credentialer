package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// KongKonnectAccessToken detects personal (kpat_) and system (spat_) access tokens of Kong Konnect.
// Two expressions instead of (?:kpat|spat)_ as only a literal prefix allows the regexp package to skip quickly.
func KongKonnectAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Kong Konnect - Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("kpat_", "spat_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`kpat_[a-zA-Z0-9]{49}`), 0)
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`spat_[a-zA-Z0-9]{49}`), 0)
	return pattern
}
