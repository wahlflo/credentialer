package tokens

import (
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"regexp"
)

func SlackOAuthBotAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Slack - OAuth v2 Bot Access Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("xoxb-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("xoxb-[0-9]{10,13}-[0-9]{10,13}-[0-9a-zA-Z]{24,34}"), 0)
	return pattern
}

func SlackOAuthUserAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Slack - OAuth v2 User Access Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("xoxp-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("xoxp-[0-9]{10,13}-[0-9]{10,13}(-[0-9]{10,13})?-[0-9a-zA-Z]{24,34}"), 0)
	return pattern
}

func SlackOAuthConfigurationToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Slack - OAuth v2 Configuration Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("xoxe")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("xoxe.xoxp-1-[0-9a-zA-Z]{166}"), 0)
	return pattern
}

func SlackOAuthRefreshToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Slack - OAuth v2 Refresh Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("xoxe-1-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("xoxe-1-[0-9a-zA-Z]{147}"), 0)
	return pattern
}

// SlackWebhookToken detects Slack webhook URLs (incoming webhooks and workflow triggers).
// The complete URL is matched, as the path segments alone are too unspecific.
func SlackWebhookToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Slack - Webhook URL", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("hooks.slack.com/")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("https://hooks\\.slack\\.com/(?:services|workflows|triggers)/T[A-Z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9_]+(?:/[A-Za-z0-9_]+)*"), 0)
	return pattern
}

func SlackAppLevelToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Slack - App-Level Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("xapp-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("xapp-[0-9]+-[A-Z0-9]+-[0-9]+-[a-fA-F0-9]{64}"), 0)
	return pattern
}
