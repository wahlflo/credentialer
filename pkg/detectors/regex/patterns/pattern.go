package patterns

import (
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

type Pattern interface {
	GetPatternName() string
	GetMatches(filename string, file []byte) []string
	GetSeverity() interfaces.FindingSeverity
	GetConfidence() interfaces.FindingConfidence
	PerformQualityCheck(originalFinding interfaces.Finding, fileToCheck interfaces.LoadedFile, llm interfaces.LlmConnector) interfaces.Finding
}
