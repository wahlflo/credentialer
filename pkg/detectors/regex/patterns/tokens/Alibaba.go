package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// AlibabaCloudAccessKeyId detects tokens of the format `LTAI[a-zA-Z0-9]{12,21}`.
func AlibabaCloudAccessKeyId() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Alibaba Cloud - AccessKey ID", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("LTAI")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`LTAI[a-zA-Z0-9]{12,21}`), 0)
	return pattern
}
