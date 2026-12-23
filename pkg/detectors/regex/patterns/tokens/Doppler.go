package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func DopplerToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Doppler - Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("dp.pt.", "dp.st.", "dp.sa.", "dp.ct.", "dp.scim.", "dp.audit.")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("dp\\.(?:pt|st|sa|ct|scim|audit)\\.[a-zA-Z0-9]{40,44}"), 0)
	return pattern
}
