package tokens

import (
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"regexp"
)

func TelegramBotToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Telegram - Bot Authentication Token", interfaces.FindingPriorityHigh)
	pattern.AddRegexPattern(regexp.MustCompile("(?m)(\\W|^)(?:bot)?([0-9]{5,16}:A[a-zA-Z0-9_-]{32,34})(\\W|$)"), 2)
	return pattern
}
