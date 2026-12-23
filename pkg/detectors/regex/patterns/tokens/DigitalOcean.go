package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func DigitalOceanToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("DigitalOcean - Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("dop_v1_", "doo_v1_", "dor_v1_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("do[por]_v1_[a-f0-9]{64}"), 0)
	return pattern
}
