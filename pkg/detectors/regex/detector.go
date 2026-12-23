package regex

import (
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns/command_line_parameters"
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns/hardcoded_credentials"
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns/password_hashes"
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns/private_keys"
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns/public_keys"
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns/tokens"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"unicode/utf8"
)

var BasicPattern = []patterns.Pattern{
	command_line_parameters.HardcodedPasswordParameterInCurl(),
	command_line_parameters.HardcodedPasswordParameterInMySqlCli(),
	command_line_parameters.HardcodedPasswordParameterInSshpass(),

	hardcoded_credentials.AuthorizationHttpHeader(),
	hardcoded_credentials.CredentialsInUri(),

	password_hashes.Argon2(),
	password_hashes.BCrypt(),
	password_hashes.MD5(),
	password_hashes.Sha256(),
	password_hashes.Sha512(),

	private_keys.PrivateKeyInXml(),
	private_keys.PrivateKeyGeneric(),
	private_keys.PuttyPrivateKeys(),

	public_keys.PublicKeyInXml(),
	public_keys.OpenSSHPublicKey(),
	public_keys.PkcsPublicKey(),

	tokens.AmazonMarketingServicesAuthToken(),
	tokens.AwsAccessKeyId(),
	tokens.AwsSecretKey(),
	tokens.FacebookAccessToken(),
	tokens.GitHubPersonalAccessToken(),
	tokens.GitHubOAuthAccessToken(),
	tokens.GitHubAppUserToServerToken(),
	tokens.GitHubServerToServerToken(),
	tokens.GitHubAppRefreshToken(),
	tokens.GitLabPersonalAccessToken(),
	tokens.GitLabJobToken(),
	tokens.GoogleCloudApiKey(),
	tokens.MailChimpAccessToken(),
	tokens.MailgunAccessToken(),
	tokens.PyPiAuthenticationToken(),
	tokens.SlackOAuthBotAccessToken(),
	tokens.SlackOAuthUserAccessToken(),
	tokens.SlackOAuthConfigurationToken(),
	tokens.SlackOAuthRefreshToken(),
	tokens.SlackWebhookToken(),
	tokens.StripeApiKey(),
	tokens.TelegramBotToken(),
	tokens.TwilioAccessToken(),
	tokens.JsonWebToken(),
	tokens.DopplerToken(),
	tokens.SupabaseAccessToken(),
	tokens.PlanetScaleToken(),
	tokens.SquareAccessToken(),
	tokens.SquareOAuthSecret(),
	tokens.MicrosoftTeamsWebhookUrl(),
	tokens.DiscordWebhookUrl(),
	tokens.SentryOrganizationToken(),
	tokens.SentryUserToken(),
	tokens.NewRelicUserApiKey(),
	tokens.LinearApiKey(),
	tokens.PostmanApiKey(),
	tokens.GrafanaServiceAccountToken(),
	tokens.GrafanaCloudToken(),
	tokens.AtlassianApiToken(),
	tokens.DigitalOceanToken(),
	tokens.ShopifyAccessToken(),
	tokens.AgeSecretKey(),
	tokens.StripeRestrictedApiKey(),
	tokens.StripeWebhookSigningSecret(),
	tokens.SendGridApiKey(),
	tokens.HuggingFaceAccessToken(),
	tokens.DockerHubAccessToken(),
	tokens.TerraformCloudApiToken(),
	tokens.HashiCorpVaultServiceToken(),
	tokens.HashiCorpVaultBatchToken(),
	tokens.GoogleOAuthClientSecret(),
	tokens.AzureEntraIdClientSecret(),
	tokens.AzureStorageAccountKey(),
	tokens.SlackAppLevelToken(),
	tokens.GitLabRunnerAuthenticationToken(),
	tokens.GitLabRunnerRegistrationToken(),
	tokens.GitLabDeployToken(),
	tokens.GitLabFeedToken(),
	tokens.GitLabScimOAuthToken(),
	tokens.GitLabPipelineTriggerToken(),
	tokens.GitLabCiBuildToken(),
	tokens.GitLabOAuthApplicationSecret(),
	tokens.GitLabJobScopedRunnerToken(),
	tokens.GitLabIncomingMailToken(),
	tokens.GitLabAgentForKubernetesToken(),
	tokens.GitLabWorkspaceToken(),
	tokens.GitLabFeatureFlagsClientToken(),
	tokens.GitLabHealthCheckAccessToken(),
	tokens.SlackRotatingToken(),
	tokens.SlackWorkflowToken(),
	tokens.HashiCorpVaultRecoveryToken(),
	tokens.SentryServiceAccountToken(),
	tokens.SupabaseSecretKey(),
	tokens.OpenAiProjectApiKey(),
	tokens.OpenAiLegacyApiKey(),
	tokens.AnthropicApiKey(),
	tokens.AnthropicAdminApiKey(),
	tokens.NpmAccessToken(),
	tokens.GitHubFineGrainedPersonalAccessToken(),
	tokens.GroqApiKey(),
	tokens.XAiApiKey(),
	tokens.OpenRouterApiKey(),
	tokens.NvidiaApiKey(),
	tokens.ReplicateApiToken(),
	tokens.PineconeApiKey(),
	tokens.LangfuseSecretKey(),
	tokens.LangfusePublicKey(),
	tokens.WeightsAndBiasesApiKey(),
	tokens.HuggingFaceOrganizationApiToken(),
	tokens.BuildkiteApiAccessToken(),
	tokens.CircleCiPersonalApiToken(),
	tokens.BitbucketAppPassword(),
	tokens.BitbucketDataCenterHttpAccessToken(),
	tokens.PulumiAccessToken(),
	tokens.PrefectApiKey(),
	tokens.SonarCloudToken(),
	tokens.SourcegraphAccessToken(),
	tokens.SourcegraphCodyGatewayKey(),
	tokens.FlyIoAccessToken(),
	tokens.HerokuApiKey(),
	tokens.TailscaleKey(),
	tokens.AzureContainerRegistryPassword(),
	tokens.KongKonnectAccessToken(),
	tokens.AlibabaCloudAccessKeyId(),
	tokens.CloudflareGlobalApiKey(),
	tokens.GoogleOAuthAccessToken(),
	tokens.SalesforceConsumerKey(),
	tokens.FigmaPersonalAccessToken(),
	tokens.ContentfulPersonalAccessToken(),
	tokens.GitBookApiToken(),
	tokens.ReadMeApiKey(),
	tokens.TypeformPersonalAccessToken(),
	tokens.LoopsApiKey(),
	tokens.PostHogPersonalApiKey(),
	tokens.RootlyApiKey(),
	tokens.RazorpayLiveKeyId(),
	tokens.FlutterwaveSecretKey(),
	tokens.SquareApplicationId(),
	tokens.ZapierWebhookUrl(),
	tokens.AdafruitIoApiKey(),
}

type Detector struct {
	patterns []*patternWithKeywords
	llm      interfaces.LlmConnector

	// keyword prefilter: all keywords of all patterns, found with a single pass over the file
	keywords       [][]byte
	keywordIds     map[string]int
	keywordMatcher *keywordMatcher
}

// patternWithKeywords links a pattern to the ids of its keywords in the keyword matcher
type patternWithKeywords struct {
	pattern    patterns.Pattern
	keywordIds []int
}

func NewRegexDetector() *Detector {
	detector := &Detector{
		patterns:   make([]*patternWithKeywords, 0, len(BasicPattern)),
		keywordIds: make(map[string]int),
	}
	for _, pattern := range BasicPattern {
		detector.addPattern(pattern)
	}
	detector.keywordMatcher = newKeywordMatcher(detector.keywords)
	return detector
}

// AddPattern adds a pattern to the detector. It must not be called while files are scanned.
func (detector *Detector) AddPattern(pattern patterns.Pattern) {
	detector.addPattern(pattern)
	detector.keywordMatcher = newKeywordMatcher(detector.keywords)
}

func (detector *Detector) addPattern(pattern patterns.Pattern) {
	if detector.keywordIds == nil {
		detector.keywordIds = make(map[string]int)
	}
	entry := &patternWithKeywords{pattern: pattern}
	if keywordPattern, ok := pattern.(patterns.KeywordPattern); ok {
		for _, keyword := range keywordPattern.GetKeywords() {
			lowered := lowerKeyword(keyword)
			if len(lowered) == 0 {
				continue
			}
			id, exists := detector.keywordIds[string(lowered)]
			if !exists {
				id = len(detector.keywords)
				detector.keywordIds[string(lowered)] = id
				detector.keywords = append(detector.keywords, lowered)
			}
			entry.keywordIds = append(entry.keywordIds, id)
		}
	}
	detector.patterns = append(detector.patterns, entry)
}

func (detector *Detector) Inject(llm interfaces.LlmConnector) {
	detector.llm = llm
}

func (detector *Detector) Check(output interfaces.OutputFormatter, fileToCheck interfaces.LoadedFile) error {
	var foundKeywords []bool
	if detector.keywordMatcher != nil {
		foundKeywords = detector.keywordMatcher.findKeywords(fileToCheck.GetContent())
	}
	for _, entry := range detector.patterns {
		if len(entry.keywordIds) > 0 && !containsAnyKeyword(foundKeywords, entry.keywordIds) {
			continue
		}
		detector.checkPattern(output, fileToCheck, entry.pattern)
	}
	return nil
}

func containsAnyKeyword(foundKeywords []bool, keywordIds []int) bool {
	for _, id := range keywordIds {
		if id < len(foundKeywords) && foundKeywords[id] {
			return true
		}
	}
	return false
}

func (detector *Detector) checkPattern(output interfaces.OutputFormatter, fileToCheck interfaces.LoadedFile, pattern patterns.Pattern) {
	for _, match := range pattern.GetMatches(fileToCheck.GetFilename(), fileToCheck.GetContent()) {
		// only allow valid UFT8 string to minimize the false positive rate
		if utf8.ValidString(match) {
			finding := detector.createFindingOnMatch(fileToCheck, pattern, match)
			finding = pattern.PerformQualityCheck(finding, fileToCheck, detector.llm)
			if finding != nil {
				output.AddFinding(finding)
			}
		}
	}
}

func (detector *Detector) createFindingOnMatch(fileToCheck interfaces.LoadedFile, pattern patterns.Pattern, match string) interfaces.Finding {
	return interfaces.FindingInstance{
		File:                    fileToCheck,
		Name:                    pattern.GetPatternName(),
		Value:                   match,
		ContainsValue:           true,
		IsCompleteFileImportant: false,
		Severity:                pattern.GetSeverity(),
		Confidence:              pattern.GetConfidence(),
	}
}
