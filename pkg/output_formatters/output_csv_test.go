package output_formatters

import (
	"encoding/csv"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

type csvTestFile struct {
	path string
}

func (f csvTestFile) GetFilename() string { return f.path }
func (f csvTestFile) GetFilepath() string { return f.path }
func (f csvTestFile) GetContent() []byte  { return nil }

func valueFinding(name string, value string, path string) interfaces.Finding {
	return interfaces.FindingInstance{
		File:          csvTestFile{path: path},
		Name:          name,
		Value:         value,
		ContainsValue: true,
		Severity:      interfaces.FindingSeverityHigh,
		Confidence:    interfaces.FindingConfidenceMedium,
	}
}

func parseCsv(t *testing.T, content string) [][]string {
	t.Helper()
	reader := csv.NewReader(strings.NewReader(content))
	reader.FieldsPerRecord = len(csvHeader)
	records, err := reader.ReadAll()
	require.NoError(t, err, content)
	return records
}

func renderCsv(t *testing.T, findings ...interfaces.Finding) string {
	t.Helper()
	return render(t, func(f *os.File) interfaces.OutputFormatter { return NewOutputCsv(f, false) }, findings...)
}

func Test_csv_escaping_round_trip(t *testing.T) {
	values := []string{
		"plain",
		"with,comma",
		`with "quotes"`,
		`"`,
		`""`,
		"line\nbreak",
		"windows\r\nline break",
		"trailing carriage return\r",
		" leading space",
		"\tleading tab",
		`back\slash \" and \n literally`,
		"unicode: äöü € 🔑",
		"semicolon;pipe|",
		"=cmd|' /C calc'!A0",
		`\.`,
		"   ",
	}
	findings := make([]interfaces.Finding, 0, len(values))
	for i, value := range values {
		findings = append(findings, valueFinding("finding "+strconv.Itoa(i)+`, "named"`, value, `C:\dir with, comma\file "`+strconv.Itoa(i)+`".txt`))
	}

	content := renderCsv(t, findings...)
	// csv.Reader converts \r\n within quoted fields to \n, the written file keeps it unchanged
	require.Contains(t, content, "\"windows\r\nline break\"")

	records := parseCsv(t, content)
	require.Len(t, records, len(values)+1)
	require.Equal(t, csvHeader, records[0])
	for i, value := range values {
		record := records[i+1]
		value = strings.ReplaceAll(value, "\r\n", "\n")
		require.Equal(t, []string{"high", "medium", "6", "finding " + strconv.Itoa(i) + `, "named"`, value,
			`C:\dir with, comma\file "` + strconv.Itoa(i) + `".txt`}, record, "value %q", value)
	}
}

func Test_csv_quotes_only_where_needed(t *testing.T) {
	content := renderCsv(t, valueFinding("name", `a "b",c`, "/plain/path.txt"))
	require.Equal(t, "severity,confidence,risk_score,finding,value,location\n"+
		`high,medium,6,name,"a ""b"",c",/plain/path.txt`+"\n", content)
}

func Test_csv_finding_without_value(t *testing.T) {
	finding := interfaces.FindingInstance{
		File:       csvTestFile{path: "/home/user/.ssh/id_rsa"},
		Name:       "Interesting File Name",
		Value:      "ignored",
		Severity:   interfaces.FindingSeverityHigh,
		Confidence: interfaces.FindingConfidenceHigh,
	}
	records := parseCsv(t, renderCsv(t, finding))
	require.Equal(t, []string{"high", "high", "9", "Interesting File Name", "", "/home/user/.ssh/id_rsa"}, records[1])
}

func Test_csv_empty_and_binary_values(t *testing.T) {
	binary := string([]byte{0x00, 0xff, 0xfe, ',', '"', '\n', 0x80})
	records := parseCsv(t, renderCsv(t, valueFinding("empty", "", "a"), valueFinding("binary", binary, "b")))
	require.Equal(t, "", records[1][4])
	// invalid UTF-8 is written unchanged, csv.Reader replaces it, so only compare the structure
	require.Len(t, records, 3)
	require.Equal(t, "binary", records[2][3])
	require.Equal(t, "b", records[2][5])
}

func Test_csv_without_findings_contains_only_header(t *testing.T) {
	require.Equal(t, "severity,confidence,risk_score,finding,value,location\n", renderCsv(t))
}

func Test_csv_is_valid_with_concurrent_writers(t *testing.T) {
	file, err := os.Create(t.TempDir() + "/output.csv")
	require.NoError(t, err)
	output := NewOutputCsv(file, false)
	output.Start()
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				output.AddFinding(valueFinding("worker "+strconv.Itoa(worker), "value,\"\n"+strconv.Itoa(i), "file"))
			}
		}(worker)
	}
	wg.Wait()
	output.Finished()
	require.NoError(t, file.Close())
	content, err := os.ReadFile(file.Name())
	require.NoError(t, err)
	require.Len(t, parseCsv(t, string(content)), 8*200+1)
}
