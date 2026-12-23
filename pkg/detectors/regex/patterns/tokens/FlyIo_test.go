package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_FlyIoAccessToken_positive(t *testing.T) {
	for _, token := range []string{
		"Fly" + "V1 fm2_" + strings.Repeat("lJPE+/=,_-aB3xY9", 8),
	} {
		requireTokenMatches(t, FlyIoAccessToken(), token)
	}
}

func Test_FlyIoAccessToken_negative(t *testing.T) {
	for _, content := range []string{
		"Fly" + "V1 fm2_" + strings.Repeat("lJPE+/=,_-aB3xY9", 4),
		"x" + "Fly" + "V1 fm2_" + strings.Repeat("lJPE+/=,_-aB3xY9", 8),
		"FlyV1 fm2_EXAMPLE",
	} {
		require.Empty(t, FlyIoAccessToken().GetMatches("", []byte(content)), content)
	}
}
