package private_keys

import (
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"regexp"
	"strings"
)

func PuttyPrivateKeys() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Private Key - Key for Putty", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("putty-user-key-file-")
	pattern.AddRegexPattern(regexp.MustCompile("(?is)PuTTY-User-Key-File-\\d: .*"), 0)
	pattern.SetQualityCheck(puttyPrivateKeyQualityCheck)
	return pattern
}

func puttyPrivateKeyQualityCheck(originalFinding interfaces.Finding, fileToCheck interfaces.LoadedFile, llm interfaces.LlmConnector) interfaces.Finding {
	if strings.Contains(originalFinding.GetValue(), "Encryption: none") {
		return originalFinding
	}

	// lower severity if private key is encrypted
	return interfaces.FindingInstance{
		File:                    originalFinding.GetFile(),
		Name:                    "Private Key - Key for Putty (encrypted)",
		Value:                   originalFinding.GetValue(),
		ContainsValue:           originalFinding.GetContainsValue(),
		IsCompleteFileImportant: originalFinding.GetIsCompleteFileImportant(),
		Severity:                interfaces.FindingSeverityLow,
		Confidence:              originalFinding.GetConfidence(),
	}
}
