package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func AgeSecretKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("age - Encryption Secret Key", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("age-secret-key-1")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("AGE-SECRET-KEY-1[023456789ACDEFGHJKLMNPQRSTUVWXYZ]{58}"), 0)
	return pattern
}
