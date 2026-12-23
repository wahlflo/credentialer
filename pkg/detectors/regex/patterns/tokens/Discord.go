package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func DiscordWebhookUrl() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Discord - Webhook URL", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("discord.com/api/", "discordapp.com/api/")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("https://(?:ptb\\.|canary\\.)?discord(?:app)?\\.com/api/(?:v[0-9]+/)?webhooks/[0-9]{17,20}/[a-zA-Z0-9_-]{60,}"), 0)
	return pattern
}
