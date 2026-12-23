package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func DopplerToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Doppler - Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("dp.pt.", "dp.st.", "dp.sa.", "dp.said.", "dp.ct.", "dp.scim.", "dp.audit.")
	// formats from https://docs.doppler.com/reference/auth-token-formats
	// service tokens can contain the name of the environment, e.g. dp.st.dev.<random>
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("dp\\.st\\.(?:[a-z0-9_-]{2,35}\\.)?[a-zA-Z0-9]{40,44}"), 0)
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("dp\\.(?:ct|pt|sa|said|scim|audit)\\.[a-zA-Z0-9]{40,44}"), 0)
	return pattern
}
