package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_SalesforceConsumerKey_positive(t *testing.T) {
	for _, token := range []string{
		"3M" + "VG9" + strings.Repeat("aB3.xY9+/=Zq", 7) + "Ab",
	} {
		requireTokenMatches(t, SalesforceConsumerKey(), token)
	}
}

func Test_SalesforceConsumerKey_negative(t *testing.T) {
	for _, content := range []string{
		"3M" + "VG9" + strings.Repeat("aB3.xY9+/=Zq", 3),
		"x" + "3M" + "VG9" + strings.Repeat("aB3.xY9+/=Zq", 7) + "Ab",
	} {
		require.Empty(t, SalesforceConsumerKey().GetMatches("", []byte(content)), content)
	}
}
