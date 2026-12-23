package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// PrefectApiKey detects tokens of the format `pnu_[a-zA-Z0-9]{36}`.
func PrefectApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Prefect - API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("pnu_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`pnu_[a-zA-Z0-9]{36}`), 0)
	return pattern
}
