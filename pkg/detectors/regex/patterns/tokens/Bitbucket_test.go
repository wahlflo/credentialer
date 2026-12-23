package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_BitbucketAppPassword_positive(t *testing.T) {
	for _, token := range []string{
		"AT" + "BB" + strings.Repeat("aB3xY9Zq", 4),
	} {
		requireTokenMatches(t, BitbucketAppPassword(), token)
	}
}

func Test_BitbucketAppPassword_negative(t *testing.T) {
	for _, content := range []string{
		"AT" + "BB" + strings.Repeat("aB3xY9Zq", 3) + "aB3",
		"x" + "AT" + "BB" + strings.Repeat("aB3xY9Zq", 4),
		"ATBB_EXAMPLE",
	} {
		require.Empty(t, BitbucketAppPassword().GetMatches("", []byte(content)), content)
	}
}

func Test_BitbucketDataCenterHttpAccessToken_positive(t *testing.T) {
	for _, token := range []string{
		"BB" + "DC-" + strings.Repeat("aB3+/xY9", 5) + "Qw7e",
	} {
		requireTokenMatches(t, BitbucketDataCenterHttpAccessToken(), token)
	}
}

func Test_BitbucketDataCenterHttpAccessToken_negative(t *testing.T) {
	for _, content := range []string{
		"BB" + "DC-" + strings.Repeat("aB3+/xY9", 4) + "Qw7",
		"x" + "BB" + "DC-" + strings.Repeat("aB3+/xY9", 5) + "Qw7e",
		"BB" + "DC-" + strings.Repeat("aB3xY9Zq", 6) + "Qw7e",
		"BBDC-EXAMPLE",
	} {
		require.Empty(t, BitbucketDataCenterHttpAccessToken().GetMatches("", []byte(content)), content)
	}
}
