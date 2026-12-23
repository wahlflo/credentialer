package regex

import (
	"bytes"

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
	tokens.OpenAiProjectApiKey(),
	tokens.OpenAiLegacyApiKey(),
	tokens.AnthropicApiKey(),
	tokens.AnthropicAdminApiKey(),
	tokens.NpmAccessToken(),
	tokens.GitHubFineGrainedPersonalAccessToken(),
}

type Detector struct {
	patterns []*patternWithKeywords
	llm      interfaces.LlmConnector
}

// patternWithKeywords caches the keywords of a pattern as byte slices,
// so that they do not have to be converted for every scanned file.
type patternWithKeywords struct {
	pattern  patterns.Pattern
	keywords [][]byte
}

func newPatternWithKeywords(pattern patterns.Pattern) *patternWithKeywords {
	entry := &patternWithKeywords{pattern: pattern}
	if keywordPattern, ok := pattern.(patterns.KeywordPattern); ok {
		for _, keyword := range keywordPattern.GetKeywords() {
			entry.keywords = append(entry.keywords, patterns.ToLowerASCII([]byte(keyword)))
		}
	}
	return entry
}

func NewRegexDetector() *Detector {
	detector := &Detector{
		patterns: make([]*patternWithKeywords, 0, len(BasicPattern)),
		llm:      nil,
	}
	for _, pattern := range BasicPattern {
		detector.AddPattern(pattern)
	}
	return detector
}

func (detector *Detector) AddPattern(pattern patterns.Pattern) {
	detector.patterns = append(detector.patterns, newPatternWithKeywords(pattern))
}

func (detector *Detector) Inject(llm interfaces.LlmConnector) {
	detector.llm = llm
}

func (detector *Detector) Check(output interfaces.OutputFormatter, fileToCheck interfaces.LoadedFile) error {
	// lower case copy of the content for the keyword prefilter, created at most once per file
	var loweredContent []byte
	for _, entry := range detector.patterns {
		if len(entry.keywords) > 0 {
			if loweredContent == nil {
				loweredContent = patterns.ToLowerASCII(fileToCheck.GetContent())
			}
			if !containsAnyKeyword(loweredContent, entry.keywords) {
				continue
			}
		}
		detector.checkPattern(output, fileToCheck, entry.pattern)
	}
	return nil
}

func containsAnyKeyword(loweredContent []byte, keywords [][]byte) bool {
	for _, keyword := range keywords {
		if bytes.Contains(loweredContent, keyword) {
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
		Priority:                pattern.GetFindingPriority(),
	}
}
