package tokens

import (
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"regexp"
)

func TelegramBotToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Telegram - Bot Authentication Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceMedium)
	pattern.AddKeywords(":a")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("(?:bot)?([0-9]{5,16}:A[a-zA-Z0-9_-]{32,34})"), 1)
	return pattern
}
