package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func PostmanApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Postman - API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("pmak-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("PMAK-[a-f0-9]{24}-[a-f0-9]{34}"), 0)
	return pattern
}
