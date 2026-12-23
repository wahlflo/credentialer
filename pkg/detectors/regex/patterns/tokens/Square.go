package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func SquareAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Square - Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("sq0atp-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("sq0atp-[0-9a-zA-Z_-]{22}"), 0)
	return pattern
}

func SquareOAuthSecret() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Square - OAuth Secret", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("sq0csp-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("sq0csp-[0-9a-zA-Z_-]{43}"), 0)
	return pattern
}

// SquareApplicationId detects tokens of the format `sq0i[a-z]{2}-[0-9A-Za-z_-]{22,43}`.
// The application id is not secret on its own, it is used together with an access token.
func SquareApplicationId() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Square - Application ID", interfaces.FindingSeverityLow, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("sq0i")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`sq0i[a-z]{2}-[0-9A-Za-z_-]{22,43}`), 0)
	return pattern
}
