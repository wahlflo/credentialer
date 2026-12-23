package interesting_file_names

import (
	"regexp"
	"strings"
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
	name string
	path string
}

func (f testFile) GetFilename() string { return f.name }
func (f testFile) GetFilepath() string { return f.path }
func (f testFile) GetContent() []byte  { return nil }

func check(t *testing.T, name string, path string) []interfaces.Finding {
	t.Helper()
	output := &collectingOutput{}
	require.NoError(t, NewInterestingFilenameDetector().Check(output, testFile{name: name, path: path}))
	return output.findings
}

func requireFinding(t *testing.T, name string, path string, expectedNamePart string) {
	t.Helper()
	findings := check(t, name, path)
	require.Len(t, findings, 1, "expected a finding for %q", path)
	require.Contains(t, findings[0].GetName(), expectedNamePart)
	require.Equal(t, interfaces.FindingSeverityHigh, findings[0].GetSeverity())
	require.Equal(t, interfaces.FindingConfidenceHigh, findings[0].GetConfidence())
}

func Test_shadow_positive(t *testing.T) {
	requireFinding(t, "shadow", "/etc/shadow", "'shadow'")
	requireFinding(t, "shadow-", "/etc/shadow-", "'shadow'")
	requireFinding(t, "shadow", `C:\backup\etc\shadow`, "'shadow'")
	requireFinding(t, "shadow", "shadow", "'shadow'")
}

func Test_shadow_negative(t *testing.T) {
	require.Empty(t, check(t, "shadow.go", "/src/shadow.go"))
	require.Empty(t, check(t, "myshadow", "/etc/myshadow"))
	require.Empty(t, check(t, "main.go", "/home/shadow/main.go"))
}

func Test_sam_positive(t *testing.T) {
	requireFinding(t, "SAM", `C:\Windows\System32\config\SAM`, "'SAM'")
	requireFinding(t, "SAM", `C:\Windows\System32\Config\SAM`, "'SAM'")
	requireFinding(t, "SAM", "/mnt/windows/Windows/System32/config/SAM", "'SAM'")
	requireFinding(t, "SAM", `config\SAM`, "'SAM'")
}

func Test_sam_negative(t *testing.T) {
	require.Empty(t, check(t, "SAM", `C:\data\SAM`))
	require.Empty(t, check(t, "SAM.txt", `C:\Windows\System32\config\SAM.txt`))
	require.Empty(t, check(t, "SAM", `C:\myconfig\SAM`))
}

func Test_filename_patterns_do_not_match_directories(t *testing.T) {
	// patterns without full path matching must only look at the file name,
	// otherwise every file inside a directory called "secrets" would be reported
	require.Empty(t, check(t, "main.go", "/repo/secrets/main.go"))
}

func Test_no_finding_for_unrelated_file(t *testing.T) {
	require.Empty(t, check(t, "main.go", "/repo/main.go"))
}

// externalPattern implements only the Pattern interface (not PathPattern),
// like patterns defined by users of this module.
type externalPattern struct{}

func (externalPattern) GetDetectedFileType() string { return "db" }
func (externalPattern) GetRegexExpression() *regexp.Regexp {
	return regexp.MustCompile(`^data\.db$`)
}
func (externalPattern) GetSeverity() interfaces.FindingSeverity {
	return interfaces.FindingSeverityLow
}
func (externalPattern) GetConfidence() interfaces.FindingConfidence {
	return interfaces.FindingConfidenceLow
}

func Test_external_pattern_without_path_interface_matches_filename(t *testing.T) {
	detector := NewInterestingFilenameDetector()
	detector.ClearPatterns()
	detector.AddPattern(externalPattern{})

	output := &collectingOutput{}
	require.NoError(t, detector.Check(output, testFile{name: "data.db", path: "/x/data.db"}))
	require.Len(t, output.findings, 1)

	output = &collectingOutput{}
	require.NoError(t, detector.Check(output, testFile{name: "other.db", path: "/data.db/other.db"}))
	require.Empty(t, output.findings)
}

// requireFindingForPath checks the file name detector for a path given with Unix separators
// and for the same path with Windows separators.
func requireFindingForPath(t *testing.T, path string, expectedNamePart string, severity interfaces.FindingSeverity, confidence interfaces.FindingConfidence) {
	t.Helper()
	for _, p := range []string{path, strings.ReplaceAll(path, "/", `\`)} {
		findings := check(t, baseName(p), p)
		require.Len(t, findings, 1, "expected a finding for %q", p)
		require.Contains(t, findings[0].GetName(), expectedNamePart, p)
		require.Equal(t, severity, findings[0].GetSeverity(), p)
		require.Equal(t, confidence, findings[0].GetConfidence(), p)
	}
}

func requireNoFindingForPath(t *testing.T, path string) {
	t.Helper()
	for _, p := range []string{path, strings.ReplaceAll(path, "/", `\`)} {
		require.Empty(t, check(t, baseName(p), p), p)
	}
}

func baseName(path string) string {
	return path[strings.LastIndexAny(path, `/\`)+1:]
}
