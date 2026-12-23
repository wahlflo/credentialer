package patterns

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func boundedPattern(expression string, group int) *SimpleRegexPattern {
	pattern := NewSimpleRegexPattern("test", interfaces.FindingSeverityLow, interfaces.FindingConfidenceLow)
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(expression), group)
	return pattern
}

func Test_word_boundaries(t *testing.T) {
	pattern := boundedPattern(`tok_[a-z]{3}`, 0)
	require.Equal(t, []string{"tok_abc"}, pattern.GetMatches("", []byte("tok_abc")))
	require.Equal(t, []string{"tok_abc"}, pattern.GetMatches("", []byte(`x="tok_abc"`)))
	require.Equal(t, []string{"tok_abc"}, pattern.GetMatches("", []byte("a\r\ntok_abc\r\n")))
	require.Equal(t, []string{"tok_abc"}, pattern.GetMatches("", []byte("ätok_abcö"))) // non-ASCII is not a word character, like \W
	require.Equal(t, []string{"tok_abc", "tok_def"}, pattern.GetMatches("", []byte("tok_abc tok_def")))
	require.Empty(t, pattern.GetMatches("", []byte("xtok_abc")))
	require.Empty(t, pattern.GetMatches("", []byte("_tok_abc")))
	require.Empty(t, pattern.GetMatches("", []byte("tok_abcd")))
	require.Empty(t, pattern.GetMatches("", []byte("tok_abc1")))
	require.Empty(t, pattern.GetMatches("", []byte("")))
}

func Test_word_boundaries_with_group(t *testing.T) {
	pattern := boundedPattern(`(?:bot)?([0-9]{3}:[a-z]{3})`, 1)
	require.Equal(t, []string{"123:abc"}, pattern.GetMatches("", []byte("/bot123:abc/")))
	require.Equal(t, []string{"123:abc"}, pattern.GetMatches("", []byte("123:abc")))
	require.Empty(t, pattern.GetMatches("", []byte("robot123:abc")))
}

func Test_isWordCharacter_matches_regexp_word_class(t *testing.T) {
	word := regexp.MustCompile(`^\w$`)
	for c := 0; c < 256; c++ {
		require.Equal(t, word.Match([]byte{byte(c)}), isWordCharacter(byte(c)), "character %d", c)
	}
}

// Test_word_boundaries_equivalent_to_regex compares the boundary check in code with the old
// expression form `(\W|^)(X)(\W|$)` on random input. Every match of the old form must be found.
// The new form may find additional matches: the old form consumes the separating character,
// so it misses a second token which directly follows the first one ("tokA tokB").
func Test_word_boundaries_equivalent_to_regex(t *testing.T) {
	expressions := []string{
		`ghp_[a-zA-Z0-9]{6}`,
		`sk_live_[0-9a-zA-Z]{3,8}`,
		`pypi-[a-zA-Z0-9_-]+`,
		`xoxb-[0-9]{2,3}-[0-9a-zA-Z]{3,4}`,
		`[0-9a-f]{4}-us[0-9]{1,2}`,
	}
	fragments := []string{"ghp_", "sk_live_", "pypi-", "xoxb-", "-us", "a", "B", "7", "0", "f", "_", "-", " ", "\n", "\"", ".", "ä", "12", "abc"}
	random := rand.New(rand.NewSource(42))
	for _, expression := range expressions {
		oldForm := NewSimpleRegexPattern("old", interfaces.FindingSeverityLow, interfaces.FindingConfidenceLow)
		oldForm.AddRegexPattern(regexp.MustCompile(`(?m)(\W|^)(`+expression+`)(\W|$)`), 2)
		newForm := boundedPattern(expression, 0)

		for i := 0; i < 3000; i++ {
			var builder strings.Builder
			for j := random.Intn(30); j >= 0; j-- {
				builder.WriteString(fragments[random.Intn(len(fragments))])
			}
			content := []byte(builder.String())
			newMatches := newForm.GetMatches("", content)
			remaining := append([]string{}, newMatches...)
			for _, oldMatch := range oldForm.GetMatches("", content) {
				index := indexOf(remaining, oldMatch)
				require.GreaterOrEqual(t, index, 0, "expression %q: match %q of old form missing in %q", expression, oldMatch, content)
				remaining = append(remaining[:index], remaining[index+1:]...)
			}
		}
	}
}

func indexOf(values []string, value string) int {
	for i, v := range values {
		if v == value {
			return i
		}
	}
	return -1
}

func Test_word_boundaries_valid_match_inside_rejected_match(t *testing.T) {
	// the first candidate "pypi-pypi-abc" is rejected because of the leading 'x',
	// the search must continue inside of it to find "pypi-abc"
	pattern := boundedPattern(`pypi-[a-zA-Z0-9_-]+`, 0)
	require.Equal(t, []string{"pypi-abc"}, pattern.GetMatches("", []byte("xpypi-pypi-abc")))
}
