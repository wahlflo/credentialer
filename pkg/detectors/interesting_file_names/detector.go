package interesting_file_names

import (
	"strings"

	"github.com/wahlflo/credentialer/pkg/interfaces"
)

type InterestingFilenameDetector struct {
	patterns []Pattern
}

func NewInterestingFilenameDetector() *InterestingFilenameDetector {
	return &InterestingFilenameDetector{
		patterns: loadDefaultPatterns(),
	}
}

func (detector *InterestingFilenameDetector) Inject(llm interfaces.LlmConnector) {
	// LLM is not useful for this detector
}

func (detector *InterestingFilenameDetector) ClearPatterns() {
	detector.patterns = make([]Pattern, 0)
}

func (detector *InterestingFilenameDetector) AddPattern(pattern Pattern) {
	detector.patterns = append(detector.patterns, pattern)
}

func (detector *InterestingFilenameDetector) Check(output interfaces.OutputFormatter, fileToCheck interfaces.LoadedFile) error {
	var detectedFindings []interfaces.Finding
	filename := fileToCheck.GetFilename()
	normalizedPath := ""
	for _, p := range detector.patterns {
		subject := filename
		if pathPattern, ok := p.(PathPattern); ok && pathPattern.MatchesFullPath() {
			if normalizedPath == "" {
				normalizedPath = normalizePath(fileToCheck.GetFilepath())
			}
			subject = normalizedPath
		}
		if p.GetRegexExpression().MatchString(subject) {
			detectedFindings = append(detectedFindings, createFinding(fileToCheck, "Interesting File Name - "+p.GetDetectedFileType(), p.GetSeverity(), p.GetConfidence()))
		}
	}

	if len(detectedFindings) == 0 {
		return nil
	}

	// select the finding with the highest severity (and confidence)
	output.AddFinding(interfaces.GetMostRelevantFinding(detectedFindings))
	return nil
}

// normalizePath converts Windows and Unix path separators to '/' so that path patterns
// work independently of the operating system the scan runs on.
func normalizePath(path string) string {
	return strings.ReplaceAll(path, "\\", "/")
}

func createFinding(fileToCheck interfaces.LoadedFile, fileType string, severity interfaces.FindingSeverity, confidence interfaces.FindingConfidence) interfaces.Finding {
	return &interfaces.FindingInstance{
		File:                    fileToCheck,
		Name:                    "Interesting File Name: " + fileType,
		ContainsValue:           false,
		IsCompleteFileImportant: true,
		Severity:                severity,
		Confidence:              confidence,
	}
}
