package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// ReadMeApiKey detects tokens of the format `rdme_[a-z0-9]{70}`.
func ReadMeApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("ReadMe - API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("rdme_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`rdme_[a-z0-9]{70}`), 0)
	return pattern
}
