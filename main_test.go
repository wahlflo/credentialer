package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"github.com/wahlflo/credentialer/pkg/output_formatters"
)

type testFile struct{}

func (testFile) GetFilename() string { return "a.txt" }
func (testFile) GetFilepath() string { return "dir/a.txt" }
func (testFile) GetContent() []byte  { return nil }

func runFilter(t *testing.T, minSeverity string, minConfidence string) (string, error) {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "findings"))
	require.NoError(t, err)
	o := &appOptions{
		parsedOutputFormat: output_formatters.NewOutputCsv(file, false),
		minSeverity:        minSeverity,
		minConfidence:      minConfidence,
	}
	if err := o.applyFindingFilter(); err != nil {
		require.NoError(t, file.Close())
		return "", err
	}
	o.parsedOutputFormat.Start()
	o.parsedOutputFormat.AddFinding(interfaces.FindingInstance{File: testFile{}, Name: "uncertain", Severity: interfaces.FindingSeverityHigh, Confidence: interfaces.FindingConfidenceLow})
	o.parsedOutputFormat.AddFinding(interfaces.FindingInstance{File: testFile{}, Name: "certain", Severity: interfaces.FindingSeverityMedium, Confidence: interfaces.FindingConfidenceHigh})
	o.parsedOutputFormat.Finished()
	require.NoError(t, file.Close())
	content, err := os.ReadFile(file.Name())
	require.NoError(t, err)
	return string(content), nil
}

func Test_finding_filter_defaults_report_everything(t *testing.T) {
	content, err := runFilter(t, "low", "low")
	require.NoError(t, err)
	require.Contains(t, content, "uncertain")
	require.Contains(t, content, "certain")
}

func Test_finding_filter_min_confidence(t *testing.T) {
	content, err := runFilter(t, "low", "Medium")
	require.NoError(t, err)
	require.NotContains(t, content, "uncertain")
	require.Contains(t, content, ",certain,")
}

func Test_finding_filter_min_severity(t *testing.T) {
	content, err := runFilter(t, "high", "low")
	require.NoError(t, err)
	require.Contains(t, content, "uncertain")
	require.NotContains(t, content, ",certain,")
}

func Test_finding_filter_invalid_values(t *testing.T) {
	_, err := runFilter(t, "critical", "low")
	require.Error(t, err)
	require.True(t, strings.Contains(err.Error(), "-min-severity"))

	_, err = runFilter(t, "low", "")
	require.Error(t, err)
	require.True(t, strings.Contains(err.Error(), "-min-confidence"))
}
