package output_formatters

import (
	"bytes"
	"encoding/csv"
	"os"
	"strconv"

	"github.com/wahlflo/credentialer/pkg/interfaces"
)

var csvHeader = []string{"severity", "confidence", "risk_score", "finding", "value", "location"}

type outputCsv struct {
	baseOutput
	buffer bytes.Buffer
	writer *csv.Writer
}

// NewOutputCsv generates an output formatter for csv tables (RFC 4180)
// where each finding is represented in a row in the resulting table
func NewOutputCsv(file *os.File, useColor bool) interfaces.OutputFormatter {
	output := &outputCsv{
		baseOutput: *newBaseOutput(file, useColor),
	}
	// the record is formatted into a buffer first, so that it can be written as one colored line
	output.writer = csv.NewWriter(&output.buffer)
	output.printoutFinding = output.PrintoutFinding
	return output
}

func (output *outputCsv) Start() {
	output.Log(output.formatRecord(csvHeader))
}

// PrintoutFinding is called while the mutex of baseOutput is held, therefore the shared buffer is safe.
func (output *outputCsv) PrintoutFinding(finding interfaces.Finding) {
	value := ""
	if finding.GetContainsValue() {
		value = finding.GetValue()
	}
	riskScore := interfaces.GetRiskScore(finding)
	record := []string{
		finding.GetSeverity().ToString(),
		finding.GetConfidence().ToString(),
		strconv.Itoa(int(riskScore)),
		finding.GetName(),
		value,
		finding.GetFile().GetFilepath(),
	}
	output.LogWithColor(riskScore, output.formatRecord(record))
}

// formatRecord quotes fields containing separators, quotes, line breaks or leading spaces
// and doubles quotes within fields, as specified by RFC 4180.
func (output *outputCsv) formatRecord(record []string) string {
	output.buffer.Reset()
	// writing into a bytes.Buffer can not fail
	_ = output.writer.Write(record)
	output.writer.Flush()
	return output.buffer.String()
}

func (output *outputCsv) Finished() {

}
