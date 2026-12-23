package tokens

import (
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"regexp"
)

func FacebookAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Facebook - Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("eaacedeose0cba")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("EAACEdEose0cBA[a-zA-Z0-9]{10,1000}"), 0)
	return pattern
}
