package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// Tests for formats documented by the vendors, see the links in the pattern files.

func requireTokenMatches(t *testing.T, pattern patterns.Pattern, token string) {
	t.Helper()
	for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
		require.Equal(t, []string{token}, pattern.GetMatches("", []byte(content)), content)
	}
}

func Test_Slack_legacy_user_tokens_with_short_secret(t *testing.T) {
	// "User tokens created before August 2016 may have secrets with 6 or 10 characters instead of 32."
	for _, secret := range []string{"d6bc76", "d6bc768412", strings.Repeat("aB3", 11)} {
		requireTokenMatches(t, SlackOAuthUserAccessToken(), "xo"+"xp-"+"1234567890-1234567890-1234567890-"+secret)
	}
	for _, secret := range []string{"d6bc7", "d6bc7684", "d6bc76841234"} {
		require.Empty(t, SlackOAuthUserAccessToken().GetMatches("", []byte("xo"+"xp-1234567890-1234567890-"+secret)), secret)
	}
}

func Test_Slack_rotating_tokens(t *testing.T) {
	body := "1-" + strings.Repeat("Mi0yLTEyMzQ", 10)
	requireTokenMatches(t, SlackOAuthConfigurationToken(), "xo"+"xe.xoxp-"+body)
	requireTokenMatches(t, SlackOAuthConfigurationToken(), "xo"+"xe.xoxp-1-1234-"+strings.Repeat("aB3", 20))
	requireTokenMatches(t, SlackOAuthRefreshToken(), "xo"+"xe-"+body)
	requireTokenMatches(t, SlackRotatingToken(), "xo"+"xe.xoxb-"+body)
	requireTokenMatches(t, SlackRotatingToken(), "xo"+"xe.xapp-"+body)
	require.Empty(t, SlackRotatingToken().GetMatches("", []byte("xoxe.xoxb-1-...")))
	require.Empty(t, SlackOAuthConfigurationToken().GetMatches("", []byte("xoxeAxoxp-"+body)))
}

func Test_Slack_workflow_token(t *testing.T) {
	requireTokenMatches(t, SlackWorkflowToken(), "xw"+"fp-"+strings.Repeat("aB3-", 8))
	require.Empty(t, SlackWorkflowToken().GetMatches("", []byte("xwfp-abc")))
	require.Empty(t, SlackWorkflowToken().GetMatches("", []byte("axwfp-"+strings.Repeat("aB3-", 8))))
}

func Test_Slack_webhook_url_without_services(t *testing.T) {
	// incoming_webhook.url in the OAuth response, see https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks
	url := "https://hooks.slack.com/" + "T00000000/B00000000/" + strings.Repeat("aB3", 8)
	requireTokenMatches(t, SlackWebhookToken(), url)
	require.Empty(t, SlackWebhookToken().GetMatches("", []byte("https://hooks.slack.com/")))
}

func Test_HuggingFace_oauth_token(t *testing.T) {
	requireTokenMatches(t, HuggingFaceAccessToken(), "hf_"+"oauth_"+strings.Repeat("aB3", 12))
	require.Empty(t, HuggingFaceAccessToken().GetMatches("", []byte("hf_oauth_...")))
}

func Test_HashiCorpVaultRecoveryToken(t *testing.T) {
	requireTokenMatches(t, HashiCorpVaultRecoveryToken(), "hv"+"r."+"CvmS4c0DPTvHv5eJgXWMJg9r")
	require.Empty(t, HashiCorpVaultRecoveryToken().GetMatches("", []byte("hvr."+"CvmS4c0DPTvHv5eJgXWMJg9")))
	require.Empty(t, HashiCorpVaultRecoveryToken().GetMatches("", []byte("xhvr."+"CvmS4c0DPTvHv5eJgXWMJg9r")))
}

func Test_Stripe_organization_key(t *testing.T) {
	requireTokenMatches(t, StripeApiKey(), "sk_"+"org_live_"+strings.Repeat("aB3", 10))
	require.Empty(t, StripeApiKey().GetMatches("", []byte("sk_org_live_...")))
	require.Empty(t, StripeApiKey().GetMatches("", []byte("sk_org_test_"+strings.Repeat("aB3", 10))))
}

func Test_SentryServiceAccountToken(t *testing.T) {
	// format sntrym_[A-Za-z0-9+/=]+_[A-Za-z0-9+/]{43}, see https://docs.sentry.io/security-legal-pii/security/token-formats/
	token := "sntry" + "m_" + "eyJpYXQiOjE3MDAwMDAwMDAsIm9yZyI6ImV4YW1wbGUifQ==" + "_" + strings.Repeat("aB3+/", 8) + "aB3"
	requireTokenMatches(t, SentryServiceAccountToken(), token)
	require.Empty(t, SentryServiceAccountToken().GetMatches("", []byte("sntrym_abc")))
}

func Test_Discord_webhook_documented_formats(t *testing.T) {
	// example token from https://docs.discord.com/developers/resources/webhook (100 characters)
	token := "3d89bb7572e0fb30d8128367b3b1b44fecd1726de135cbe28a41f8b2f777c372ba2939e72279b94526ff5d1bd4358d65cf11"
	for _, url := range []string{
		"https://discord.com/api/webhooks/" + "223704706495545344/" + token,
		"https://discord.com/api/v10/webhooks/" + "223704706495545344/" + token,
	} {
		requireTokenMatches(t, DiscordWebhookUrl(), url)
	}
	require.Empty(t, DiscordWebhookUrl().GetMatches("", []byte("https://discord.com/api/v10/webhooks/223704706495545344/abc")))
}

func Test_SupabaseSecretKey(t *testing.T) {
	requireTokenMatches(t, SupabaseSecretKey(), "sb_"+"secret_"+strings.Repeat("aB3_-", 6))
	require.Empty(t, SupabaseSecretKey().GetMatches("", []byte("sb_secret_xxx")))
	// publishable keys are safe to expose
	require.Empty(t, SupabaseSecretKey().GetMatches("", []byte("sb_publishable_"+strings.Repeat("aB3_-", 6))))
}

func Test_Age_documented_example_keys(t *testing.T) {
	// examples from https://c2sp.org/age
	requireTokenMatches(t, AgeSecretKey(), "AGE-SECRET-KEY-"+"1GFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPQ4EGAEX")
	requireTokenMatches(t, AgeSecretKey(), "AGE-SECRET-KEY-"+"PQ-1XX76JRALNLXDMEW0CRK45QMCCH4X06SE84UN3VPM33W6HWDX0H3SK3ZQFR")
	require.Empty(t, AgeSecretKey().GetMatches("", []byte("AGE-SECRET-KEY-PQ-1XX76JRALNLXDMEW0CRK45QMCCH4X06SE84UN3VPM33W6HWDX0H3SK3ZQF")))
}

func Test_Azure_storage_emulator_key_is_not_reported(t *testing.T) {
	pattern := AzureStorageAccountKey()
	emulator := "AccountName=devstoreaccount1;AccountKey=" + azureStorageEmulatorKey
	matches := pattern.GetMatches("", []byte("UseDevelopmentStorage=false;"+emulator+";"))
	require.Equal(t, []string{emulator}, matches)
	finding := interfaces.FindingInstance{Name: pattern.GetPatternName(), Value: emulator, ContainsValue: true, Severity: pattern.GetSeverity(), Confidence: pattern.GetConfidence()}
	require.Nil(t, pattern.PerformQualityCheck(finding, nil, nil))

	real := "AccountName=mystorage;AccountKey=" + strings.Repeat("aB3+", 21) + "aB==" // 86 characters + ==
	finding.Value = real
	require.NotNil(t, pattern.PerformQualityCheck(finding, nil, nil))
}
