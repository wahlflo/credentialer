package output_formatters

import (
	"fmt"
	"github.com/fatih/color"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"os"
	"sync"
)

type baseOutput struct {
	mutex              sync.Mutex
	idsOfFoundFindings map[string]struct{}
	file               *os.File
	useColor           bool
	printoutFinding    func(finding interfaces.Finding)
}

func newBaseOutput(file *os.File, useColor bool) *baseOutput {
	return &baseOutput{
		mutex:              sync.Mutex{},
		idsOfFoundFindings: make(map[string]struct{}),
		file:               file,
		useColor:           useColor && writesToConsole(file),
	}
}

// writesToConsole reports if the findings are written to the console. The color package only checks
// if stdout is a terminal, so without this check escape codes would end up in output files (-o).
func writesToConsole(file *os.File) bool {
	return file == os.Stdout
}

func (output *baseOutput) AddFinding(finding interfaces.Finding) {
	output.mutex.Lock()
	defer output.mutex.Unlock()

	findingId := calculateFindingIdentifier(finding)
	if _, found := output.idsOfFoundFindings[findingId]; !found {
		output.idsOfFoundFindings[findingId] = struct{}{}
		output.printoutFinding(finding)
	}
}

func (output *baseOutput) LogWithColor(riskScore interfaces.RiskScore, message string) {
	sprint := output.getColorOutputFunctionFromRiskScore(riskScore)
	formattedString := sprint(message)
	if _, err := output.file.WriteString(formattedString); err != nil {
		panic(err)
	}
}

func (output *baseOutput) Log(message string) {
	if _, err := output.file.WriteString(message); err != nil {
		panic(err)
	}
}

func (output *baseOutput) getColorOutputFunctionFromRiskScore(riskScore interfaces.RiskScore) func(a ...interface{}) string {
	if !output.useColor {
		return fmt.Sprint
	}
	return color.New(colorOfRiskScore(riskScore)).Sprint
}

// colorOfRiskScore returns red for a high risk (6, 9), magenta for a medium risk (3, 4)
// and yellow for a low risk (1, 2).
func colorOfRiskScore(riskScore interfaces.RiskScore) color.Attribute {
	switch {
	case riskScore < interfaces.MinRiskScore || riskScore > interfaces.MaxRiskScore:
		panic("risk score is not covered")
	case riskScore >= 6:
		return color.FgRed
	case riskScore >= 3:
		return color.FgMagenta
	default:
		return color.FgYellow
	}
}
