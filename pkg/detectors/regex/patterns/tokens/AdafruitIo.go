package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// AdafruitIoApiKey detects tokens of the format `aio_[a-zA-Z0-9]{28}`.
func AdafruitIoApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Adafruit IO - API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("aio_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`aio_[a-zA-Z0-9]{28}`), 0)
	return pattern
}
