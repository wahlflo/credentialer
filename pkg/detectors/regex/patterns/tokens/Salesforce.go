package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// SalesforceConsumerKey detects tokens of the format `3MVG9[0-9a-zA-Z._+/=]{80,}`.
// The consumer key is the OAuth client id, it is only critical together with the consumer secret.
func SalesforceConsumerKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Salesforce - Connected App Consumer Key", interfaces.FindingSeverityLow, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("3MVG9")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`3MVG9[0-9a-zA-Z._+/=]{80,}`), 0)
	return pattern
}
