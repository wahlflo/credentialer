package tokens

import (
	"regexp"
	"strings"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func AzureStorageAccountKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Azure - Storage Account Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("accountkey=")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("AccountName=[a-z0-9]{3,24};AccountKey=[A-Za-z0-9+/]{86}=="), 0)
	pattern.SetQualityCheck(qualityCheckAzureStorageEmulatorKey)
	return pattern
}

// azureStorageEmulatorKey is the publicly known key of the storage emulator Azurite, it has no
// security purpose, see https://learn.microsoft.com/en-us/azure/storage/common/storage-configure-connection-string
const azureStorageEmulatorKey = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="

func qualityCheckAzureStorageEmulatorKey(originalFinding interfaces.Finding, _ interfaces.LoadedFile, _ interfaces.LlmConnector) interfaces.Finding {
	if strings.HasSuffix(originalFinding.GetValue(), ";AccountKey="+azureStorageEmulatorKey) {
		return nil
	}
	return originalFinding
}

func AzureEntraIdClientSecret() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Azure - Entra ID (Azure AD) Client Secret", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceMedium)
	pattern.AddKeywords("q~")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("[a-zA-Z0-9_~.-]{3}[0-9]Q~[a-zA-Z0-9_~.-]{31,34}"), 0)
	return pattern
}
