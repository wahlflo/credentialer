package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func PlanetScaleToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("PlanetScale - Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("pscale_tkn_", "pscale_pw_", "pscale_oauth_")
	// only the prefix pscale_tkn_ (service tokens) is documented by PlanetScale
	// (https://planetscale.com/docs/mcp/service-token), the length is not documented;
	// pscale_pw_ (database passwords) and pscale_oauth_ are used by PlanetScale but not documented
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("pscale_(?:tkn|pw|oauth)_[a-zA-Z0-9_.-]{32,}"), 0)
	return pattern
}
