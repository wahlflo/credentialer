package tokens

import (
	"bytes"
	"math/rand"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func azureContainerRegistrySample() string {
	return strings.Repeat("aB3+/xY9", 5) + "Qw" + "+ACR" + "aB3xY9"
}

func Test_AzureContainerRegistryPassword_positive(t *testing.T) {
	token := azureContainerRegistrySample()
	requireTokenMatches(t, AzureContainerRegistryPassword(), token)
	for _, content := range []string{
		"docker login myregistry.azurecr.io -u myregistry -p " + token,
		"password: " + token + "\r\n",
		token + "," + token,
		"\x00" + token + "\xff",
	} {
		matches := AzureContainerRegistryPassword().GetMatches("", []byte(content))
		require.NotEmpty(t, matches, content)
		for _, match := range matches {
			require.Equal(t, token, match, content)
		}
	}
	require.Len(t, AzureContainerRegistryPassword().GetMatches("", []byte(token+","+token)), 2)
}

func Test_AzureContainerRegistryPassword_negative(t *testing.T) {
	for _, content := range []string{
		"",
		"+ACR",
		"+ACR" + "aB3xY9",
		strings.Repeat("aB3+/xY9", 5) + "Q" + "+ACR" + "aB3xY9",
		"Zz" + strings.Repeat("aB3+/xY9", 5) + "Qw" + "+ACR" + "aB3xY9",
		"/" + strings.Repeat("aB3+/xY9", 5) + "Qw" + "+ACR" + "aB3xY9",
		strings.Repeat("aB3+/xY9", 5) + "Qw" + "+ACR" + "aB3xY",
		strings.Repeat("aB3+/xY9", 5) + "Qw" + "+ACR" + "aB3xY9Q",
		strings.Repeat("aB3+/xY9", 5) + "Qw" + "+ACR" + "aB3xY9==",
		strings.Repeat("aB3+/xY9", 5) + "Q-" + "+ACR" + "aB3xY9",
		strings.Repeat("aB3+/xY9", 5) + "Qw" + "+acr" + "aB3xY9",
	} {
		require.Empty(t, AzureContainerRegistryPassword().GetMatches("", []byte(content)), content)
	}
}

// the implementation without regexp must find the same passwords as the regular expression
func Test_AzureContainerRegistryPassword_equals_regex(t *testing.T) {
	// FindAll would consume the delimiter after a password, which can be the delimiter before the
	// next one: the search is therefore continued at the end of the password, with the expression
	// which requires a delimiter in front (the end delimiter of the previous password).
	atStart := regexp.MustCompile(`^([A-Za-z0-9+/]{42}\+ACR[A-Za-z0-9]{6})(?:[^A-Za-z0-9+/=]|$)`)
	afterDelimiter := regexp.MustCompile(`[^A-Za-z0-9+/]([A-Za-z0-9+/]{42}\+ACR[A-Za-z0-9]{6})(?:[^A-Za-z0-9+/=]|$)`)
	regexMatches := func(content []byte) []string {
		matches := make([]string, 0)
		position := 0
		if location := atStart.FindSubmatchIndex(content); location != nil {
			matches = append(matches, string(content[location[2]:location[3]]))
			position = location[3]
		}
		for position < len(content) {
			from := max(position-1, 0)
			location := afterDelimiter.FindSubmatchIndex(content[from:])
			if location == nil {
				break
			}
			matches = append(matches, string(content[from+location[2]:from+location[3]]))
			position = from + location[3]
		}
		return matches
	}

	token := azureContainerRegistrySample()
	alphabet := []byte("aB3+/=-_ \n+ACR")
	random := rand.New(rand.NewSource(77))
	for i := 0; i < 2000; i++ {
		var content bytes.Buffer
		for j := 0; j < 1+random.Intn(4); j++ {
			for k := random.Intn(5); k > 0; k-- {
				content.WriteByte(alphabet[random.Intn(len(alphabet))])
			}
			sample := token
			if random.Intn(3) == 0 {
				// change one character of the password
				position := random.Intn(len(sample))
				sample = sample[:position] + string(alphabet[random.Intn(len(alphabet))]) + sample[position+1:]
			}
			content.WriteString(sample)
		}
		require.Equal(t, regexMatches(content.Bytes()), AzureContainerRegistryPassword().GetMatches("", content.Bytes()), content.String())
	}
}

func BenchmarkAzureContainerRegistryPassword_5MB(b *testing.B) {
	// base64 data with the signature every 4 KB, a password every 64 KB
	random := rand.New(rand.NewSource(1))
	alphabet := []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
	content := make([]byte, 5<<20)
	for i := range content {
		content[i] = alphabet[random.Intn(len(alphabet))]
		if i%77 == 76 {
			content[i] = '\n'
		}
	}
	for i := 1000; i+60 < len(content); i += 4 << 10 {
		copy(content[i:], "+ACR")
	}
	for i := 2000; i+60 < len(content); i += 64 << 10 {
		copy(content[i:], "\n"+azureContainerRegistrySample()+"\n")
	}
	pattern := AzureContainerRegistryPassword()
	b.SetBytes(int64(len(content)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = pattern.GetMatches("", content)
	}
}
