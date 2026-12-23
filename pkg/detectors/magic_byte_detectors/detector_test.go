package magic_byte_detectors

import (
	"encoding/hex"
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
	content []byte
}

func (f testFile) GetFilename() string { return "file" }
func (f testFile) GetFilepath() string { return "/data/file" }
func (f testFile) GetContent() []byte  { return f.content }

func check(t *testing.T, content []byte) []interfaces.Finding {
	t.Helper()
	output := &collectingOutput{}
	require.NoError(t, NewMagicByteDetector().Check(output, testFile{content: content}))
	return output.findings
}

func fromHex(t *testing.T, value string) []byte {
	t.Helper()
	data, err := hex.DecodeString(value)
	require.NoError(t, err)
	return data
}

func Test_all_patterns_have_a_valid_confidence(t *testing.T) {
	for _, p := range NewMagicByteDetector().patterns {
		require.GreaterOrEqual(t, p.GetConfidence(), interfaces.FindingConfidenceLow, p.GetDetectedFileType())
		require.LessOrEqual(t, p.GetConfidence(), interfaces.FindingConfidenceHigh, p.GetDetectedFileType())
	}
}

func Test_keepass_has_high_confidence(t *testing.T) {
	findings := check(t, append(fromHex(t, "03d9a29a67fb4b"), 0x00, 0x01))
	require.Len(t, findings, 1)
	require.Contains(t, findings[0].GetName(), "KeePass KDBX")
	require.Equal(t, interfaces.FindingSeverityMedium, findings[0].GetSeverity())
	require.Equal(t, interfaces.FindingConfidenceHigh, findings[0].GetConfidence())
}

func Test_generic_magic_bytes_have_medium_confidence(t *testing.T) {
	// the BKS header consists of two small integers which also occur in other binary files
	findings := check(t, fromHex(t, "0000000100000014"))
	require.Len(t, findings, 1)
	require.Contains(t, findings[0].GetName(), "BKS V1")
	require.Equal(t, interfaces.FindingConfidenceMedium, findings[0].GetConfidence())
}

func Test_no_finding_for_other_files(t *testing.T) {
	require.Empty(t, check(t, nil))
	require.Empty(t, check(t, []byte("text file\r\n")))
	// magic bytes have to be at the start of the file
	require.Empty(t, check(t, append([]byte{0x00}, fromHex(t, "03d9a29a67fb4b")...)))
	// truncated magic bytes
	require.Empty(t, check(t, fromHex(t, "03d9a29a67fb")))
}
