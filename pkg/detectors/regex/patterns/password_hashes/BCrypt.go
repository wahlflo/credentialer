package password_hashes

import (
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"regexp"
)

func BCrypt() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Password Hash: BCrypt", interfaces.FindingSeverityMedium, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("$2a$", "$2b$", "$2y$")
	pattern.AddRegexPattern(regexp.MustCompile("(?m)(^|:|;)(\\$2[ayb]\\$\\d{1,2}\\$[./A-Za-z0-9]{53})($|:|;)"), 2)
	return pattern
}
