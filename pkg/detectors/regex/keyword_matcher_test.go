package regex

import (
	"bytes"
	"math/rand"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
)

func lowerKeywords(keywords ...string) [][]byte {
	result := make([][]byte, 0, len(keywords))
	for _, keyword := range keywords {
		result = append(result, lowerKeyword(keyword))
	}
	return result
}

func Test_keywordMatcher_finds_keywords(t *testing.T) {
	matcher := newKeywordMatcher(lowerKeywords("ghp_", "xoxe", "xoxe-1-", "-us", "sk"))
	require.Equal(t, []bool{true, false, false, false, false}, matcher.findKeywords([]byte("token=ghp_abc")))
	require.Equal(t, []bool{false, true, true, false, false}, matcher.findKeywords([]byte("xoxe-1-abc"))) // overlapping keywords
	require.Equal(t, []bool{false, false, false, true, true}, matcher.findKeywords([]byte("task-us")))    // keyword at the end
	require.Equal(t, []bool{false, false, false, false, false}, matcher.findKeywords([]byte("nothing here")))
	require.Equal(t, []bool{false, false, false, false, false}, matcher.findKeywords(nil))
}

func Test_keywordMatcher_is_case_insensitive(t *testing.T) {
	matcher := newKeywordMatcher(lowerKeywords("AKIA", "sk_live_"))
	require.Equal(t, []bool{true, true}, matcher.findKeywords([]byte("akia SK_LIVE_")))
	require.Equal(t, []bool{true, true}, matcher.findKeywords([]byte("AkIa Sk_LiVe_")))
}

func Test_keywordMatcher_failure_transitions(t *testing.T) {
	// "aab" requires the automaton to fall back from "aa" to "a" when the next "a" is read
	matcher := newKeywordMatcher(lowerKeywords("aab", "ab", "bc"))
	require.Equal(t, []bool{true, true, true}, matcher.findKeywords([]byte("aaabc")))
	require.Equal(t, []bool{false, true, false}, matcher.findKeywords([]byte("xab")))
}

func Test_keywordMatcher_binary_content(t *testing.T) {
	matcher := newKeywordMatcher(lowerKeywords("$2a$", "-----"))
	content := []byte{0x00, 0xff, '$', '2', 'A', '$', 0x80, '-', '-', '-', '-', '-'}
	require.Equal(t, []bool{true, true}, matcher.findKeywords(content))
}

func Test_keywordMatcher_without_keywords(t *testing.T) {
	require.Empty(t, newKeywordMatcher(nil).findKeywords([]byte("abc")))
}

// Test_keywordMatcher_equivalent_to_bytes_contains compares the automaton with a naive
// case-insensitive search on random content and the keywords of all basic patterns.
func Test_keywordMatcher_equivalent_to_bytes_contains(t *testing.T) {
	var keywords [][]byte
	for _, pattern := range BasicPattern {
		if keywordPattern, ok := pattern.(patterns.KeywordPattern); ok {
			for _, keyword := range keywordPattern.GetKeywords() {
				keywords = append(keywords, lowerKeyword(keyword))
			}
		}
	}
	require.NotEmpty(t, keywords)
	matcher := newKeywordMatcher(keywords)

	random := rand.New(rand.NewSource(7))
	for i := 0; i < 2000; i++ {
		var content []byte
		for j := random.Intn(40); j >= 0; j-- {
			if random.Intn(3) == 0 {
				keyword := keywords[random.Intn(len(keywords))]
				// cut the keyword to also produce partial matches, randomize the case
				part := append([]byte{}, keyword[:1+random.Intn(len(keyword))]...)
				for k := range part {
					if random.Intn(2) == 0 {
						part[k] = bytes.ToUpper(part[k : k+1])[0]
					}
				}
				content = append(content, part...)
			} else {
				content = append(content, byte(random.Intn(256)))
			}
		}
		found := matcher.findKeywords(content)
		lowered := patterns.ToLowerASCII(content)
		for id, keyword := range keywords {
			require.Equal(t, bytes.Contains(lowered, keyword), found[id], "keyword %q in %q", keyword, content)
		}
	}
}

func BenchmarkKeywordMatcher_5MB(b *testing.B) {
	content := bytes.Repeat(benchmarkLine, (5<<20)/len(benchmarkLine))
	matcher := NewRegexDetector().keywordMatcher
	b.SetBytes(int64(len(content)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		matcher.findKeywords(content)
	}
}
