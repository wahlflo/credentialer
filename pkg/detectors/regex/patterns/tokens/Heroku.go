package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// HerokuApiKey detects tokens of the format `HRKU-AA[0-9a-zA-Z_-]{58}`.
func HerokuApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Heroku - API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("HRKU-AA")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`HRKU-AA[0-9a-zA-Z_-]{58}`), 0)
	return pattern
}
