package interfaces

// RiskScore combines severity and confidence of a finding into one value from 1 to 9
// (severity * confidence), so that findings can be sorted and highlighted by their risk:
//
//	            confidence low  medium  high
//	severity high          3      6      9
//	severity medium        2      4      6
//	severity low           1      2      3
type RiskScore int

const (
	MinRiskScore RiskScore = 1
	MaxRiskScore RiskScore = 9
)

// CalculateRiskScore returns severity * confidence.
func CalculateRiskScore(severity FindingSeverity, confidence FindingConfidence) RiskScore {
	return RiskScore(int(severity) * int(confidence))
}

// GetRiskScore returns the risk score of the finding.
func GetRiskScore(finding Finding) RiskScore {
	return CalculateRiskScore(finding.GetSeverity(), finding.GetConfidence())
}
