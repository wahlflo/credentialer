package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// FlyIoAccessToken detects tokens of the format `FlyV1 fm[0-9]+_[A-Za-z0-9+/=,_-]{100,}`.
func FlyIoAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Fly.io - Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("FlyV1 fm")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`FlyV1 fm[0-9]+_[A-Za-z0-9+/=,_-]{100,}`), 0)
	return pattern
}
