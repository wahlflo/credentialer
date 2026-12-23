package tokens

import (
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"regexp"
)

func AmazonMarketingServicesAuthToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Amazon Marketing Services - Authentication Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("amzn.mws.")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("amzn\\.mws\\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"), 0)
	return pattern
}
