package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func PlanetScaleToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("PlanetScale - Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("pscale_tkn_", "pscale_pw_", "pscale_oauth_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("pscale_(?:tkn|pw|oauth)_[a-zA-Z0-9_.-]{32,64}"), 0)
	return pattern
}
