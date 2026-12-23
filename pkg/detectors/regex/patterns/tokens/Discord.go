package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func DiscordWebhookUrl() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Discord - Webhook URL", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("/api/webhooks/")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("https://(?:ptb\\.|canary\\.)?discord(?:app)?\\.com/api/webhooks/[0-9]{17,20}/[a-zA-Z0-9_-]{60,68}"), 0)
	return pattern
}
