package private_keys

import (
	"errors"
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"golang.org/x/crypto/ssh"
	"regexp"
	"strings"
)

func PrivateKeyGeneric() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Private Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("private key")

	pattern.AddRegexPattern(regexp.MustCompile("(?is)-----BEGIN.{0,20}? PRIVATE KEY( BLOCK)?-----(.*?)-----END.{0,20}? PRIVATE KEY( BLOCK)?-----"), 0)

	pattern.SetQualityCheck(privateKeyQualityCheck)

	return pattern
}

func privateKeyQualityCheck(originalFinding interfaces.Finding, fileToCheck interfaces.LoadedFile, llm interfaces.LlmConnector) interfaces.Finding {
	// Lower severity for encrypted Private Keys, the key structure itself is unique (high confidence)
	if strings.Contains(originalFinding.GetValue(), "ENCRYPTED") {
		return interfaces.FindingInstance{
			File:                    originalFinding.GetFile(),
			Name:                    "Encrypted Private Key",
			Value:                   originalFinding.GetValue(),
			ContainsValue:           true,
			IsCompleteFileImportant: false,
			Severity:                interfaces.FindingSeverityLow,
			Confidence:              interfaces.FindingConfidenceHigh,
		}
	}

	// For OpenSSH keys one can not identify if the key is encrypted or not by the identifier
	if strings.Contains(originalFinding.GetValue(), "OPENSSH") {
		if isOpenSshKeyEncrypted(originalFinding.GetValue()) {
			return interfaces.FindingInstance{
				File:                    originalFinding.GetFile(),
				Name:                    "Encrypted OPENSSH Private Key",
				Value:                   originalFinding.GetValue(),
				ContainsValue:           true,
				IsCompleteFileImportant: false,
				Severity:                interfaces.FindingSeverityLow,
				Confidence:              interfaces.FindingConfidenceHigh,
			}
		} else {
			return interfaces.FindingInstance{
				File:                    originalFinding.GetFile(),
				Name:                    "Unencrypted OPENSSH Private Key",
				Value:                   originalFinding.GetValue(),
				ContainsValue:           true,
				IsCompleteFileImportant: false,
				Severity:                interfaces.FindingSeverityHigh,
				Confidence:              interfaces.FindingConfidenceHigh,
			}
		}
	}

	return originalFinding
}

func isOpenSshKeyEncrypted(keyData string) bool {
	_, err := ssh.ParseRawPrivateKey([]byte(keyData))
	if err != nil {
		var passphraseMissingError *ssh.PassphraseMissingError
		if errors.As(err, &passphraseMissingError) {
			return true
		}
		return false
	}
	return false
}
