package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_HerokuApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"HR" + "KU-AA" + strings.Repeat("aB3_-xY9", 7) + "aB",
	} {
		requireTokenMatches(t, HerokuApiKey(), token)
	}
}

func Test_HerokuApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"HR" + "KU-AA" + strings.Repeat("aB3_-xY9", 7) + "a",
		"HR" + "KU-AA" + strings.Repeat("aB3_-xY9", 7) + "aBc",
		"HRKU-AAEXAMPLE",
	} {
		require.Empty(t, HerokuApiKey().GetMatches("", []byte(content)), content)
	}
}
