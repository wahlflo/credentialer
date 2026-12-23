package tokens

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
)

// prefixTokenSamples contains one valid sample for every prefix based token pattern of issue #77.
func prefixTokenSamples() []struct {
	pattern patterns.Pattern
	token   string
} {
	return []struct {
		pattern patterns.Pattern
		token   string
	}{
		{GroqApiKey(), "gs" + "k_" + strings.Repeat("aB3xY9Zq", 6) + "aB3x"},
		{XAiApiKey(), "xa" + "i-" + strings.Repeat("aB3xY9Zq", 10)},
		{OpenRouterApiKey(), "sk-" + "or-v1-" + strings.Repeat("0123456789abcdef", 4)},
		{NvidiaApiKey(), "nv" + "api-" + strings.Repeat("aB3_-xY9", 8)},
		{ReplicateApiToken(), "r8" + "_" + strings.Repeat("aB3xY9Zq", 4) + "aB-x9"},
		{PineconeApiKey(), "pc" + "sk_" + "4Xyz9" + "_" + strings.Repeat("aB3xY9Zq", 7) + "aB3xY9Z"},
		{LangfuseSecretKey(), "sk-" + "lf-" + "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f"},
		{LangfusePublicKey(), "pk-" + "lf-" + "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f"},
		{WeightsAndBiasesApiKey(), "wandb" + "_v1_" + strings.Repeat("aB3xY9Zq", 3) + "aB3" + "_" + strings.Repeat("aB3xY9Zq", 6) + "a"},
		{HuggingFaceOrganizationApiToken(), "api" + "_org_" + strings.Repeat("aB3xY9Zq", 4) + "Lm"},
		{BuildkiteApiAccessToken(), "bk" + "ua_" + strings.Repeat("a1b2c3d4", 5)},
		{CircleCiPersonalApiToken(), "CCI" + "PAT_" + strings.Repeat("aB3xY9Zq", 2) + "aB3xY9" + "_" + strings.Repeat("0123456789abcdef", 2) + "01234567"},
		{BitbucketAppPassword(), "AT" + "BB" + strings.Repeat("aB3xY9Zq", 4)},
		{BitbucketDataCenterHttpAccessToken(), "BB" + "DC-" + strings.Repeat("aB3+/xY9", 5) + "Qw7e"},
		{PulumiAccessToken(), "pu" + "l-" + strings.Repeat("0123456789abcdef", 2) + "01234567"},
		{PrefectApiKey(), "pn" + "u_" + strings.Repeat("aB3xY9Zq", 4) + "aB3x"},
		{SonarCloudToken(), "sq" + "co_" + strings.Repeat("aB3xY9Zq", 7) + "aB3"},
		{SourcegraphAccessToken(), "sg" + "p_" + strings.Repeat("0123456789abcdef", 1) + "_" + strings.Repeat("0123456789abcdef", 2) + "01234567"},
		{SourcegraphCodyGatewayKey(), "sl" + "k_" + strings.Repeat("0123456789abcdef", 4)},
		{FlyIoAccessToken(), "Fly" + "V1 fm2_" + strings.Repeat("lJPE+/=,_-aB3xY9", 8)},
		{HerokuApiKey(), "HR" + "KU-AA" + strings.Repeat("aB3_-xY9", 7) + "aB"},
		{TailscaleKey(), "ts" + "key-auth-" + "kABCDEF1CNTRL" + "-" + strings.Repeat("aB3xY9Zq", 4)},
		{AzureContainerRegistryPassword(), strings.Repeat("aB3+/xY9", 5) + "Qw" + "+ACR" + "aB3xY9"},
		{KongKonnectAccessToken(), "kp" + "at_" + strings.Repeat("aB3xY9Zq", 6) + "a"},
		{AlibabaCloudAccessKeyId(), "LT" + "AI" + "5tXgRPqwF1DhBf6Q1uZ5"},
		{CloudflareGlobalApiKey(), "cf" + "k_" + strings.Repeat("aB3xY9Zq", 5) + "0123abcd"},
		{GoogleOAuthAccessToken(), "ya" + "29." + strings.Repeat("aB3_-xY9", 5) + "aB"},
		{SalesforceConsumerKey(), "3M" + "VG9" + strings.Repeat("aB3.xY9+/=Zq", 7) + "Ab"},
		{FigmaPersonalAccessToken(), "fi" + "gp_" + strings.Repeat("aB3_-xY9", 5) + "Ab3Q"},
		{ContentfulPersonalAccessToken(), "CF" + "PAT-" + strings.Repeat("aB3_-xY9", 5) + "Ab3"},
		{GitBookApiToken(), "gb" + "_api_" + strings.Repeat("aB3xY9Zq", 5)},
		{ReadMeApiKey(), "rd" + "me_" + strings.Repeat("a1b2c3d4", 8) + "a1b2c3"},
		{TypeformPersonalAccessToken(), "tf" + "p_" + strings.Repeat("aB3xY9Zq", 5) + "_" + "aB3x"},
		{LoopsApiKey(), "lo" + "ops_ak_" + strings.Repeat("aB3xY9Zq", 6) + "_" + "aB3xY9"},
		{PostHogPersonalApiKey(), "ph" + "x_" + strings.Repeat("aB3xY9Zq", 5) + "aB3"},
		{RootlyApiKey(), "ro" + "otly_" + strings.Repeat("0123456789abcdef", 4)},
		{RazorpayLiveKeyId(), "rz" + "p_live_" + "aB3xY9ZqLm7Kp2"},
		{FlutterwaveSecretKey(), "FLW" + "SECK-" + strings.Repeat("a1b2c3d4", 4) + "-X"},
		{SquareApplicationId(), "sq" + "0idp-" + strings.Repeat("aB3_-xY9", 2) + "aB3x9Q"},
		{ZapierWebhookUrl(), "https://hooks.zapier.com/" + "hooks/catch/" + "1234567/" + "abc12de"},
		{AdafruitIoApiKey(), "ai" + "o_" + strings.Repeat("aB3xY9Zq", 3) + "aB3x"},
	}
}

func Test_prefix_tokens_edge_cases(t *testing.T) {
	random := make([]byte, 1<<16)
	rand.New(rand.NewSource(77)).Read(random)

	for _, sample := range prefixTokenSamples() {
		name := sample.pattern.GetPatternName()
		require.NotEmpty(t, sample.pattern.(patterns.KeywordPattern).GetKeywords(), name)

		// empty file and binary data without token
		require.Empty(t, sample.pattern.GetMatches("", []byte{}), name)
		require.Empty(t, sample.pattern.GetMatches("", random), name)

		// token embedded in binary data
		binary := append(append(append([]byte{}, random[:100]...), 0x00), []byte(sample.token)...)
		binary = append(append(binary, 0xff), random[100:200]...)
		require.Contains(t, sample.pattern.GetMatches("", binary), sample.token, name)

		// several tokens in one file with Windows line endings
		content := "a=" + sample.token + "\r\n" + "b=" + sample.token + "\r\n"
		require.Equal(t, []string{sample.token, sample.token}, sample.pattern.GetMatches("", []byte(content)), name)

		// the keywords are contained in every match (otherwise the prefilter would drop findings)
		lowered := strings.ToLower(sample.token)
		found := false
		for _, keyword := range sample.pattern.(patterns.KeywordPattern).GetKeywords() {
			found = found || strings.Contains(lowered, keyword)
		}
		require.True(t, found, name)
	}
}
