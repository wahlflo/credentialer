package output_formatters

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fatih/color"
	"github.com/stretchr/testify/require"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

type testFile struct {
	path string
}

func (f testFile) GetFilename() string { return filepath.Base(f.path) }
func (f testFile) GetFilepath() string { return f.path }
func (f testFile) GetContent() []byte  { return nil }

func newFinding(name string, severity interfaces.FindingSeverity, confidence interfaces.FindingConfidence) interfaces.Finding {
	return interfaces.FindingInstance{
		File:          testFile{path: "dir/" + name + ".txt"},
		Name:          name,
		Value:         "value of " + name,
		ContainsValue: true,
		Severity:      severity,
		Confidence:    confidence,
	}
}

// render writes the findings with the given formatter into a temporary file and returns its content.
func render(t *testing.T, create func(file *os.File) interfaces.OutputFormatter, findings ...interfaces.Finding) string {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "output"))
	require.NoError(t, err)
	output := create(file)
	output.Start()
	for _, finding := range findings {
		output.AddFinding(finding)
	}
	output.Finished()
	require.NoError(t, file.Close())
	content, err := os.ReadFile(file.Name())
	require.NoError(t, err)
	return string(content)
}

func Test_json_output_contains_severity_and_confidence(t *testing.T) {
	content := render(t, func(f *os.File) interfaces.OutputFormatter { return NewOutputJson(f, false) },
		newFinding("a", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceLow))

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(content)), &parsed))
	require.Equal(t, "high", parsed["severity"])
	require.Equal(t, "low", parsed["confidence"])
	require.Equal(t, float64(3), parsed["risk_score"])
	require.Equal(t, "a", parsed["name"])
	require.Equal(t, "value of a", parsed["value"])
	require.NotContains(t, parsed, "priority")
}

func Test_csv_output_contains_severity_and_confidence(t *testing.T) {
	content := render(t, func(f *os.File) interfaces.OutputFormatter { return NewOutputCsv(f, false) },
		newFinding("a", interfaces.FindingSeverityMedium, interfaces.FindingConfidenceHigh))

	require.Equal(t, "severity,confidence,risk_score,finding,value,location\nmedium,high,6,a,value of a,dir/a.txt\n", content)
}

func Test_text_output_contains_severity_and_confidence(t *testing.T) {
	content := render(t, func(f *os.File) interfaces.OutputFormatter { return NewOutputText(f, false) },
		newFinding("a", interfaces.FindingSeverityLow, interfaces.FindingConfidenceMedium))

	require.Contains(t, content, "Severity: low\n")
	require.Contains(t, content, "Confidence: medium\n")
	require.Contains(t, content, "Risk Score: 2\n")
	require.NotContains(t, content, "Priority")
}

func Test_color_of_risk_score(t *testing.T) {
	expected := map[interfaces.RiskScore]color.Attribute{
		1: color.FgYellow, 2: color.FgYellow,
		3: color.FgMagenta, 4: color.FgMagenta,
		6: color.FgRed, 9: color.FgRed,
	}
	for score, attribute := range expected {
		require.Equal(t, attribute, colorOfRiskScore(score), score)
	}
	require.Panics(t, func() { colorOfRiskScore(0) })
	require.Panics(t, func() { colorOfRiskScore(10) })
}

func Test_no_escape_codes_in_output_files(t *testing.T) {
	// the color package enables colors if stdout is a terminal, also when writing to a file
	previous := color.NoColor
	color.NoColor = false
	defer func() { color.NoColor = previous }()

	for _, create := range []func(f *os.File) interfaces.OutputFormatter{
		func(f *os.File) interfaces.OutputFormatter { return NewOutputText(f, true) },
		func(f *os.File) interfaces.OutputFormatter { return NewOutputCsv(f, true) },
		func(f *os.File) interfaces.OutputFormatter { return NewOutputJson(f, true) },
	} {
		content := render(t, create, newFinding("a", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh))
		require.NotContains(t, content, "\x1b[")
	}
	require.True(t, writesToConsole(os.Stdout))
}

func Test_filtered_output(t *testing.T) {
	all := []interfaces.Finding{
		newFinding("high-high", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh),
		newFinding("high-low", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceLow),
		newFinding("low-high", interfaces.FindingSeverityLow, interfaces.FindingConfidenceHigh),
		newFinding("medium-medium", interfaces.FindingSeverityMedium, interfaces.FindingConfidenceMedium),
	}
	tests := []struct {
		minSeverity   interfaces.FindingSeverity
		minConfidence interfaces.FindingConfidence
		expected      []string
	}{
		{interfaces.FindingSeverityLow, interfaces.FindingConfidenceLow, []string{"high-high", "high-low", "low-high", "medium-medium"}},
		{interfaces.FindingSeverityHigh, interfaces.FindingConfidenceLow, []string{"high-high", "high-low"}},
		{interfaces.FindingSeverityLow, interfaces.FindingConfidenceMedium, []string{"high-high", "low-high", "medium-medium"}},
		{interfaces.FindingSeverityMedium, interfaces.FindingConfidenceMedium, []string{"high-high", "medium-medium"}},
		{interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh, []string{"high-high"}},
	}
	for _, test := range tests {
		content := render(t, func(f *os.File) interfaces.OutputFormatter {
			return NewFilteredOutput(NewOutputCsv(f, false), test.minSeverity, test.minConfidence)
		}, all...)
		lines := strings.Split(strings.TrimSpace(content), "\n")
		require.Equal(t, "severity,confidence,risk_score,finding,value,location", lines[0], "Start has to be forwarded")
		var names []string
		for _, line := range lines[1:] {
			names = append(names, strings.Split(line, ",")[3])
		}
		require.Equal(t, test.expected, names, "min severity %s, min confidence %s", test.minSeverity.ToString(), test.minConfidence.ToString())
	}
}

func Test_filtered_output_without_findings(t *testing.T) {
	content := render(t, func(f *os.File) interfaces.OutputFormatter {
		return NewFilteredOutput(NewOutputJson(f, false), interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	}, newFinding("a", interfaces.FindingSeverityMedium, interfaces.FindingConfidenceHigh))
	require.Empty(t, content)
}
