package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// LoopsApiKey detects tokens of the format `loops_ak_[0-9A-Za-z]{48}_[0-9A-Za-z]{6}`.
func LoopsApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Loops - API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("loops_ak_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`loops_ak_[0-9A-Za-z]{48}_[0-9A-Za-z]{6}`), 0)
	return pattern
}
