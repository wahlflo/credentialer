package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// PineconeApiKey detects tokens of the format `pcsk_[A-Za-z0-9]{5,6}_[A-Za-z0-9]{63}`.
func PineconeApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Pinecone - API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("pcsk_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`pcsk_[A-Za-z0-9]{5,6}_[A-Za-z0-9]{63}`), 0)
	return pattern
}
