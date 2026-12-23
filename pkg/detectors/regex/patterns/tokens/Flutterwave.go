package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// FlutterwaveSecretKey detects tokens of the format `FLWSECK-[0-9a-z]{32}-X`.
func FlutterwaveSecretKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Flutterwave - Secret Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("FLWSECK-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`FLWSECK-[0-9a-z]{32}-X`), 0)
	return pattern
}
