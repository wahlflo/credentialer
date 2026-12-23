package tokens

import (
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"regexp"
)

func PyPiAuthenticationToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("PyPi - Authentication Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceLow)
	pattern.AddKeywords("pypi-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("pypi-[a-zA-Z0-9_-]+"), 0)
	return pattern
}
