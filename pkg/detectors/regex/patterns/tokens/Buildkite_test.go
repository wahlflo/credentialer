package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_BuildkiteApiAccessToken_positive(t *testing.T) {
	for _, token := range []string{
		"bk" + "ua_" + strings.Repeat("a1b2c3d4", 5),
	} {
		requireTokenMatches(t, BuildkiteApiAccessToken(), token)
	}
}

func Test_BuildkiteApiAccessToken_negative(t *testing.T) {
	for _, content := range []string{
		"bk" + "ua_" + strings.Repeat("aB3xY9Zq", 5),
		"bk" + "ua_" + strings.Repeat("a1b2c3d4", 4) + "a1b2c3d",
		"x" + "bk" + "ua_" + strings.Repeat("a1b2c3d4", 5),
		"bkua_EXAMPLE",
	} {
		require.Empty(t, BuildkiteApiAccessToken().GetMatches("", []byte(content)), content)
	}
}
