package tokens

import (
	"bytes"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

var azureContainerRegistrySignature = []byte("+ACR")

const (
	azureContainerRegistryCharsBeforeSignature = 42
	azureContainerRegistryCharsAfterSignature  = 6
)

// azureContainerRegistryPattern finds passwords of the format [A-Za-z0-9+/]{42}\+ACR[A-Za-z0-9]{6}.
// A regular expression for this format has no literal prefix and has to try every position of the
// file (~300 ms/MB), therefore the signature is searched with bytes.Index and the surrounding
// characters are checked in code.
type azureContainerRegistryPattern struct {
	*patterns.SimpleRegexPattern
}

// AzureContainerRegistryPassword detects access keys of Azure Container Registry, they contain the
// signature +ACR at a fixed position. The password is not reported if it is part of a longer base64 string.
func AzureContainerRegistryPassword() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Azure - Container Registry Password", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords(string(azureContainerRegistrySignature))
	return azureContainerRegistryPattern{SimpleRegexPattern: pattern}
}

func (pattern azureContainerRegistryPattern) GetMatches(_ string, file []byte) []string {
	matches := make([]string, 0)
	for offset := 0; offset < len(file); {
		index := bytes.Index(file[offset:], azureContainerRegistrySignature)
		if index < 0 {
			break
		}
		signature := offset + index
		offset = signature + 1

		start := signature - azureContainerRegistryCharsBeforeSignature
		end := signature + len(azureContainerRegistrySignature) + azureContainerRegistryCharsAfterSignature
		if start < 0 || end > len(file) {
			continue
		}
		if !allBytes(file[start:signature], isBase64Character) || !allBytes(file[signature+len(azureContainerRegistrySignature):end], isAlphanumeric) {
			continue
		}
		if start > 0 && isBase64Character(file[start-1]) {
			continue
		}
		if end < len(file) && (isBase64Character(file[end]) || file[end] == '=') {
			continue
		}
		matches = append(matches, string(file[start:end]))
		offset = end
	}
	return matches
}

func allBytes(data []byte, predicate func(byte) bool) bool {
	for _, c := range data {
		if !predicate(c) {
			return false
		}
	}
	return true
}

func isAlphanumeric(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

func isBase64Character(c byte) bool {
	return isAlphanumeric(c) || c == '+' || c == '/'
}
