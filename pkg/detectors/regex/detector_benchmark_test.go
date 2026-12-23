package regex

import (
	"bytes"
	"testing"

	"github.com/wahlflo/credentialer/pkg/interfaces"
)

type discardOutput struct{}

func (discardOutput) Start()                          {}
func (discardOutput) Finished()                       {}
func (discardOutput) AddFinding(_ interfaces.Finding) {}

// source code without any secrets, the common case when scanning large amounts of files
var benchmarkLine = []byte("func main() { fmt.Println(\"hello world, nothing to see here\") } // 0123456789\n")

func benchmarkRegexDetector(b *testing.B, size int) {
	content := bytes.Repeat(benchmarkLine, size/len(benchmarkLine))
	detector := NewRegexDetector()
	file := testFile{content: content}
	b.SetBytes(int64(len(content)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = detector.Check(discardOutput{}, file)
	}
}

func BenchmarkRegexDetector_100KB(b *testing.B) { benchmarkRegexDetector(b, 100<<10) }
func BenchmarkRegexDetector_5MB(b *testing.B)   { benchmarkRegexDetector(b, 5<<20) }

func BenchmarkRegexDetector_100KB_WithKeywords(b *testing.B) {
	// worst case: the file contains keywords of many patterns, so the regexes have to run
	content := bytes.Repeat(benchmarkLine, (100<<10)/len(benchmarkLine))
	content = append(content, []byte(corpus())...)
	detector := NewRegexDetector()
	file := testFile{content: content}
	b.SetBytes(int64(len(content)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = detector.Check(discardOutput{}, file)
	}
}
