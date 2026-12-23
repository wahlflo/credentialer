package interesting_file_names

import (
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"regexp"
)

type Pattern interface {
	GetDetectedFileType() string
	GetRegexExpression() *regexp.Regexp
	GetSeverity() interfaces.FindingSeverity
	GetConfidence() interfaces.FindingConfidence
}

// PathPattern can optionally be implemented by a Pattern. If MatchesFullPath returns true,
// the regex is applied to the full file path (with all separators normalized to '/')
// instead of only to the file name.
type PathPattern interface {
	MatchesFullPath() bool
}

type pattern struct {
	regexPattern  *regexp.Regexp
	fileType      string
	severity      interfaces.FindingSeverity
	confidence    interfaces.FindingConfidence
	matchFullPath bool
}

func (pattern *pattern) GetDetectedFileType() string {
	return pattern.fileType
}

func (pattern *pattern) GetRegexExpression() *regexp.Regexp {
	return pattern.regexPattern
}

func (pattern *pattern) GetSeverity() interfaces.FindingSeverity {
	return pattern.severity
}

func (pattern *pattern) GetConfidence() interfaces.FindingConfidence {
	return pattern.confidence
}

func (pattern *pattern) MatchesFullPath() bool {
	return pattern.matchFullPath
}
