package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_SonarCloudToken_positive(t *testing.T) {
	for _, token := range []string{
		"sq" + "co_" + strings.Repeat("aB3xY9Zq", 7) + "aB3",
	} {
		requireTokenMatches(t, SonarCloudToken(), token)
	}
}

func Test_SonarCloudToken_negative(t *testing.T) {
	for _, content := range []string{
		"sq" + "co_" + strings.Repeat("aB3xY9Zq", 7) + "aB",
		"sq" + "co_" + strings.Repeat("aB3xY9Zq", 7) + "aB3x",
		"sqco_EXAMPLE",
	} {
		require.Empty(t, SonarCloudToken().GetMatches("", []byte(content)), content)
	}
}
