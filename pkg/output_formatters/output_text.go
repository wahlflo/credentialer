package output_formatters

import (
	"os"
	"strconv"

	"github.com/wahlflo/credentialer/pkg/interfaces"
)

type outputText struct {
	baseOutput
}

// NewOutputText generates an output formatter for plain text output
// this is the ideal formatter when the findings are viewed on a console
func NewOutputText(file *os.File, useColor bool) interfaces.OutputFormatter {
	output := &outputText{
		baseOutput: *newBaseOutput(file, useColor),
	}
	output.printoutFinding = output.PrintoutFinding
	return output
}

func (output *outputText) PrintoutFinding(finding interfaces.Finding) {
	output.Log("-----------------------------------" + "\n")
	riskScore := interfaces.GetRiskScore(finding)
	output.LogWithColor(riskScore, "New Finding: "+finding.GetName()+"\n")
	output.LogWithColor(riskScore, "Severity: "+finding.GetSeverity().ToString()+"\n")
	output.LogWithColor(riskScore, "Confidence: "+finding.GetConfidence().ToString()+"\n")
	output.LogWithColor(riskScore, "Risk Score: "+strconv.Itoa(int(riskScore))+"\n")

	if finding.GetContainsValue() {
		output.LogWithColor(riskScore, "Value: "+finding.GetValue()+"\n")
	}
	output.LogWithColor(riskScore, "Location: "+finding.GetFile().GetFilepath()+"\n")
	output.Log("-----------------------------------" + "\n")
}

func (output *outputText) Start() {

}

func (output *outputText) Finished() {

}
