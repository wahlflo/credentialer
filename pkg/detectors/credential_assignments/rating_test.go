package credential_assignments

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

type collectingOutput struct {
	findings []interfaces.Finding
}

func (o *collectingOutput) Start()                          {}
func (o *collectingOutput) Finished()                       {}
func (o *collectingOutput) AddFinding(f interfaces.Finding) { o.findings = append(o.findings, f) }

type testFile struct {
	content string
}

func (f testFile) GetFilename() string { return "config.py" }
func (f testFile) GetFilepath() string { return "/repo/config.py" }
func (f testFile) GetContent() []byte  { return []byte(f.content) }

func Test_credential_assignment_is_critical_but_uncertain(t *testing.T) {
	output := &collectingOutput{}
	require.NoError(t, NewCredentialAssignmentDetector().Check(output, testFile{content: "password = \"&GIw681L@7nv\"\r\n"}))
	require.NotEmpty(t, output.findings)
	for _, finding := range output.findings {
		require.Equal(t, interfaces.FindingSeverityHigh, finding.GetSeverity())
		require.Equal(t, interfaces.FindingConfidenceLow, finding.GetConfidence())
	}
}

func Test_credential_assignment_without_findings(t *testing.T) {
	output := &collectingOutput{}
	require.NoError(t, NewCredentialAssignmentDetector().Check(output, testFile{content: ""}))
	require.Empty(t, output.findings)
}
