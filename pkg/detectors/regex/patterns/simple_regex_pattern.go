package patterns

import (
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"regexp"
)

type RegexExpression struct {
	regexPattern          *regexp.Regexp
	searchedGroup         int
	requireWordBoundaries bool
}

type SimpleRegexPattern struct {
	RegexPattern []*RegexExpression
	Keywords     []string
	PatternName  string
	Severity     interfaces.FindingSeverity
	Confidence   interfaces.FindingConfidence
	QualityCheck func(originalFinding interfaces.Finding, fileToCheck interfaces.LoadedFile, llm interfaces.LlmConnector) interfaces.Finding
}

// NewSimpleRegexPattern creates a pattern whose findings get the given severity (how critical a true
// positive is) and confidence (how likely a match is a true positive: high for unique structures like
// fixed prefixes or checksums, low for generic expressions which often match non-secrets).
func NewSimpleRegexPattern(patternName string, severity interfaces.FindingSeverity, confidence interfaces.FindingConfidence) *SimpleRegexPattern {
	return &SimpleRegexPattern{
		RegexPattern: make([]*RegexExpression, 0),
		PatternName:  patternName,
		Severity:     severity,
		Confidence:   confidence,
		QualityCheck: nil,
	}
}

func (pattern *SimpleRegexPattern) AddRegexPattern(regexPattern *regexp.Regexp, matchingGroup int) {
	pattern.RegexPattern = append(pattern.RegexPattern, &RegexExpression{
		regexPattern:  regexPattern,
		searchedGroup: matchingGroup,
	})
}

// AddKeywords adds keywords for the prefilter (see KeywordPattern).
// Keywords are stored in lower case as they are compared case-insensitively.
// AddRegexPatternWithWordBoundaries adds an expression whose complete match (group 0) must not be
// preceded or followed by a word character ([0-9A-Za-z_]). It is equivalent to the expression
// `(\W|^)(<expression>)(\W|$)` but much faster: Go's regexp package can only skip quickly to
// candidate positions if an expression starts with a literal prefix like `ghp_`, which the
// leading `(\W|^)` prevents. Therefore the boundaries are checked in code instead.
func (pattern *SimpleRegexPattern) AddRegexPatternWithWordBoundaries(regexPattern *regexp.Regexp, matchingGroup int) {
	pattern.RegexPattern = append(pattern.RegexPattern, &RegexExpression{
		regexPattern:          regexPattern,
		searchedGroup:         matchingGroup,
		requireWordBoundaries: true,
	})
}

func (pattern *SimpleRegexPattern) AddKeywords(keywords ...string) {
	for _, keyword := range keywords {
		pattern.Keywords = append(pattern.Keywords, toLowerASCIIString(keyword))
	}
}

// GetKeywords implements KeywordPattern.
func (pattern *SimpleRegexPattern) GetKeywords() []string {
	return pattern.Keywords
}

func (pattern *SimpleRegexPattern) PerformQualityCheck(originalFinding interfaces.Finding, fileToCheck interfaces.LoadedFile, llm interfaces.LlmConnector) interfaces.Finding {
	if pattern.QualityCheck == nil {
		return originalFinding
	}
	return pattern.QualityCheck(originalFinding, fileToCheck, llm)
}

func (pattern *SimpleRegexPattern) SetQualityCheck(qualityCheck func(originalFinding interfaces.Finding, fileToCheck interfaces.LoadedFile, llm interfaces.LlmConnector) interfaces.Finding) {
	pattern.QualityCheck = qualityCheck
}

func (pattern *SimpleRegexPattern) GetPatternName() string {
	return pattern.PatternName
}

func (pattern *SimpleRegexPattern) GetMatches(fileName string, file []byte) []string {
	matches := make([]string, 0)
	for _, p := range pattern.RegexPattern {
		// work on the byte slice to avoid copying the whole file for every expression,
		// only the matched part is converted to a string
		var locations [][]int
		if p.requireWordBoundaries {
			locations = findAllWithWordBoundaries(p.regexPattern, file)
		} else {
			locations = p.regexPattern.FindAllSubmatchIndex(file, -1)
		}
		for _, location := range locations {
			start, end := location[2*p.searchedGroup], location[2*p.searchedGroup+1]
			if start < 0 {
				// the searched group did not participate in the match
				continue
			}
			matches = append(matches, string(file[start:end]))
		}
	}
	return matches
}

// findAllWithWordBoundaries returns the submatch indexes of all matches which have word boundaries.
// If a match is rejected because of a missing boundary, the search continues at the next byte
// instead of after the match, as a valid match can start within the rejected one
// (e.g. "xpypi-pypi-abc" contains the valid token "pypi-abc").
// As the expression is applied to sub slices, it must not use ^, $, \A, \z or \b.
func findAllWithWordBoundaries(expression *regexp.Regexp, file []byte) [][]int {
	var result [][]int
	position := 0
	for position <= len(file) {
		location := expression.FindSubmatchIndex(file[position:])
		if location == nil {
			break
		}
		for i := range location {
			if location[i] >= 0 {
				location[i] += position
			}
		}
		start, end := location[0], location[1]
		if hasWordBoundaries(file, start, end) {
			result = append(result, location)
			if end > start {
				position = end
				continue
			}
		}
		position = start + 1
	}
	return result
}

func (pattern *SimpleRegexPattern) GetSeverity() interfaces.FindingSeverity {
	return pattern.Severity
}

func (pattern *SimpleRegexPattern) GetConfidence() interfaces.FindingConfidence {
	return pattern.Confidence
}

// FindAllFullMatches returns all complete matches (group 0) of the expression.
func (expression *RegexExpression) FindAllFullMatches(content []byte) [][]byte {
	return expression.regexPattern.FindAll(content, -1)
}

// hasWordBoundaries reports if the match file[start:end] is neither preceded nor followed by a word character
func hasWordBoundaries(file []byte, start int, end int) bool {
	if start > 0 && isWordCharacter(file[start-1]) {
		return false
	}
	if end < len(file) && isWordCharacter(file[end]) {
		return false
	}
	return true
}

// isWordCharacter matches the same characters as \w in Go's regexp package: [0-9A-Za-z_]
func isWordCharacter(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || c == '_'
}
