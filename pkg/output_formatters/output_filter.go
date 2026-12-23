package output_formatters

import "github.com/wahlflo/credentialer/pkg/interfaces"

type filteredOutput struct {
	output        interfaces.OutputFormatter
	minSeverity   interfaces.FindingSeverity
	minConfidence interfaces.FindingConfidence
}

// NewFilteredOutput passes only findings to the given output formatter which reach
// the minimum severity and the minimum confidence.
func NewFilteredOutput(output interfaces.OutputFormatter, minSeverity interfaces.FindingSeverity, minConfidence interfaces.FindingConfidence) interfaces.OutputFormatter {
	return &filteredOutput{
		output:        output,
		minSeverity:   minSeverity,
		minConfidence: minConfidence,
	}
}

func (f *filteredOutput) Start() {
	f.output.Start()
}

func (f *filteredOutput) AddFinding(finding interfaces.Finding) {
	if interfaces.IsAtLeast(finding, f.minSeverity, f.minConfidence) {
		f.output.AddFinding(finding)
	}
}

func (f *filteredOutput) Finished() {
	f.output.Finished()
}
