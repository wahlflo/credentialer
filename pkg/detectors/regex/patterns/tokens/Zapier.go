package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// ZapierWebhookUrl detects tokens of the format `https://hooks\.zapier\.com/hooks/catch/[0-9]{3,}/[A-Za-z0-9]{5,}`.
// Anybody who knows the URL can trigger the Zap.
func ZapierWebhookUrl() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Zapier - Webhook URL", interfaces.FindingSeverityMedium, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("hooks.zapier.com/hooks/catch/")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`https://hooks\.zapier\.com/hooks/catch/[0-9]{3,}/[A-Za-z0-9]{5,}`), 0)
	return pattern
}
