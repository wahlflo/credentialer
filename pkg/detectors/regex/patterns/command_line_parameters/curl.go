package command_line_parameters

import (
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"regexp"
)

func HardcodedPasswordParameterInCurl() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Hardcoded curl password parameter", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceMedium)
	pattern.AddKeywords("curl")
	pattern.AddRegexPattern(regexp.MustCompile("(?m)(\\W|^)(curl\\s+-u\\s+(\"|'|)[\\w.-]+:\\S+(\"|'|)\\s+\\S+)(\\W|$)"), 2)
	return pattern
}
