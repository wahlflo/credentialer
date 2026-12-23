package interfaces

// GetMostRelevantFinding returns the finding with the highest severity,
// on equal severity the one with the higher confidence.
func GetMostRelevantFinding(findings []Finding) Finding {
	selectedItem := findings[0]
	for _, i := range findings[1:] {
		if isMoreRelevant(i, selectedItem) {
			selectedItem = i
		}
	}
	return selectedItem
}

func isMoreRelevant(a Finding, b Finding) bool {
	if a.GetSeverity() != b.GetSeverity() {
		return a.GetSeverity() > b.GetSeverity()
	}
	return a.GetConfidence() > b.GetConfidence()
}

// IsAtLeast reports if the finding reaches the given minimum severity and confidence.
func IsAtLeast(finding Finding, minSeverity FindingSeverity, minConfidence FindingConfidence) bool {
	return finding.GetSeverity() >= minSeverity && finding.GetConfidence() >= minConfidence
}
