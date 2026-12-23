package tokens

import (
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"regexp"
)

func SlackOAuthBotAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Slack - OAuth v2 Bot Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("xoxb-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("xoxb-[0-9]{10,13}-[0-9]{10,13}-[0-9a-zA-Z]{24,}"), 0)
	return pattern
}

func SlackOAuthUserAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Slack - OAuth v2 User Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("xoxp-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("xoxp-[0-9]{10,13}-[0-9]{10,13}(-[0-9]{10,13})?-(?:[0-9a-zA-Z]{24,}|[0-9a-zA-Z]{10}|[0-9a-zA-Z]{6})"), 0)
	return pattern
}

func SlackOAuthConfigurationToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Slack - OAuth v2 Configuration Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("xoxe")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("xoxe\\.xoxp-1-[0-9a-zA-Z-]{40,}"), 0)
	return pattern
}

func SlackOAuthRefreshToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Slack - OAuth v2 Refresh Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("xoxe-1-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("xoxe-1-[0-9a-zA-Z-]{40,}"), 0)
	return pattern
}

// SlackWebhookToken detects Slack webhook URLs (incoming webhooks and workflow triggers).
// The complete URL is matched, as the path segments alone are too unspecific.
func SlackWebhookToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Slack - Webhook URL", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("hooks.slack.com/")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("https://hooks\\.slack\\.com/(?:(?:services|workflows|triggers)/)?T[A-Z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9_]+(?:/[A-Za-z0-9_]+)*"), 0)
	return pattern
}

func SlackAppLevelToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Slack - App-Level Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("xapp-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("xapp-[0-9]+-[A-Z0-9]+-[0-9]+-[a-fA-F0-9]{64}"), 0)
	return pattern
}

// SlackRotatingToken detects rotating bot and app-level tokens (token rotation),
// see https://docs.slack.dev/authentication/using-token-rotation
func SlackRotatingToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Slack - Rotating Bot / App-Level Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("xoxe.xoxb-", "xoxe.xapp-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("xoxe\\.(?:xoxb|xapp)-1-[0-9a-zA-Z-]{40,}"), 0)
	return pattern
}

// SlackWorkflowToken detects workflow tokens, see https://docs.slack.dev/authentication/tokens
func SlackWorkflowToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Slack - Workflow Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("xwfp-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("xwfp-[0-9a-zA-Z-]{20,}"), 0)
	return pattern
}
