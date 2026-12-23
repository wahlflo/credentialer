package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func MicrosoftTeamsWebhookUrl() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Microsoft Teams - Incoming Webhook URL", interfaces.FindingSeverityMedium, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("webhook.office.com/webhookb2/")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("https://[a-z0-9-]+\\.webhook\\.office\\.com/webhookb2/[a-f0-9-]{36}@[a-f0-9-]{36}/IncomingWebhook/[a-f0-9]{32}/[a-f0-9-]{36}(?:/[a-zA-Z0-9_-]+)?"), 0)
	return pattern
}
