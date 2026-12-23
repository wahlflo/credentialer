package regex

import (
	"bytes"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

type collectingOutput struct {
	mutex    sync.Mutex
	findings []interfaces.Finding
}

func (o *collectingOutput) Start()    {}
func (o *collectingOutput) Finished() {}
func (o *collectingOutput) AddFinding(f interfaces.Finding) {
	o.mutex.Lock()
	defer o.mutex.Unlock()
	o.findings = append(o.findings, f)
}

func (o *collectingOutput) sortedFindings() []string {
	result := make([]string, 0, len(o.findings))
	for _, f := range o.findings {
		result = append(result, f.GetName()+" | "+f.GetValue())
	}
	sort.Strings(result)
	return result
}

type testFile struct {
	content []byte
}

func (f testFile) GetFilename() string { return "test.txt" }
func (f testFile) GetFilepath() string { return "/tmp/test.txt" }
func (f testFile) GetContent() []byte  { return f.content }

// detectorWithoutPrefilter returns a detector which evaluates every pattern on every file
func detectorWithoutPrefilter() *Detector {
	detector := &Detector{}
	for _, pattern := range BasicPattern {
		detector.patterns = append(detector.patterns, &patternWithKeywords{pattern: pattern})
	}
	return detector
}

func findings(detector *Detector, content string) []string {
	output := &collectingOutput{}
	_ = detector.Check(output, testFile{content: []byte(content)})
	return output.sortedFindings()
}

// corpus contains at least one match for every pattern of BasicPattern.
// Tokens are assembled from parts to not trigger secret scanners on this repository.
func corpus() string {
	lines := []string{
		"curl -u username:password https://example.com",
		`mysql -u username -p"password" -h hostname database_name`,
		"sshpass -p 'MY PASSWORT' ssh user@server",
		"Authorization=basic  Asdhuoiads:asduhaiusd",
		"rdp://username:password@example.com",
		"$argon2i$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$AFcPXuKYWpT7cD1vTHHVlu2HiN91K5HCvM2mNeyTAMo",
		"$2y$10$u.SFSH9FicoebQDcrd7Eeew9iDeMsbgUssDsF2/nxwsAI0ceCBXiC",
		"$1$abc123$exkqoAsgtBy9b5sF0VJSW.",
		"$5$abc123$GI0iOPTIZol4fXe7fGtkWYVzY78oYOOAYiMglOkM4z7",
		"kalyani:$6$uUSXwCvO$Ic9kN9dS0BHN.NU.5h7rAcEQbtjPjqWpej5o5y7JlrQK0hdQrzKBZB1V6CowHhCpk25PaieLcJEqC6e02ExYA.:18917:0:99999:7:::",
		"<RSAKeyPair><Modulus>qPfg</Modulus></RSAKeyPair>",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----",
		"PuTTY-User-Key-File-2: ssh-rsa\nEncryption: none",
		"<RSAKeyValue><Modulus>qPfg</Modulus></RSAKeyValue>",
		"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAQQCo9 comment",
		"-----BEGIN PUBLIC KEY-----\nMFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf\n-----END PUBLIC KEY-----",
		"amzn.mws." + "4ea38b7b-f563-7709-4bae-87aeaadc63f6",
		"AWS_ACCESS_KEY_ID=" + "AKIA" + "IOSFODNN7EXAMPLE",
		`aws_secret = "` + strings.Repeat("wJalrXUtnFEMI/K7MDENG", 2)[:40] + `"`,
		"access_token=" + "EAACEdEose0cBA" + "NTYM3rlcZAFmfpoXBtde2qTs8RlXlu18JoLANzBZBAr1kRiBhS4ukg9sPAdZAIQgZCzGaOAA3fKrcZBvpdFihFZ&lim",
		"ghp_" + strings.Repeat("A1b2C3", 5) + "1vFUtT", // valid checksum
		"gho_" + strings.Repeat("A1b2C3", 5) + "1vFUtT", // valid checksum
		"ghu_" + strings.Repeat("A1b2C3", 5) + "1vFUtT", // valid checksum
		"ghs_" + strings.Repeat("A1b2C3", 5) + "1vFUtT", // valid checksum
		"ghr_" + strings.Repeat("A1b2C3", 5) + "1vFUtT", // valid checksum
		"glpat-" + "sTcw8wx5hh7LpUusAkVh",
		"gljob-" + "sTcw8wx5hh7LpUusAkVh",
		"AIza" + "SyAxGxV2ApArc3rtM3WgYk0_wEaQx_wdOOg",
		strings.Repeat("0123456789abcdef", 2) + "-us12",
		"key-" + strings.Repeat("0123456789abcdef", 2),
		"pypi-" + "AgEIcHlwaS5vcmcCJGFi",
		"xox" + "b-1234567890-1234567890-" + strings.Repeat("aB3", 8),
		"xox" + "p-1234567890-1234567890-" + strings.Repeat("aB3", 8),
		"xox" + "e.xoxp-1-" + strings.Repeat("aB", 83),
		"xox" + "e-1-" + strings.Repeat("aB3", 49),
		"https://hooks.slack.com/services/" + "T00000000/B00000000/" + strings.Repeat("X", 24),
		"sk_" + "live_" + strings.Repeat("aB3", 8),
		"5875234851:" + "AAG7sasdnsd782839213zGo-Kl_9qWeRtYu",
		"SK" + strings.Repeat("0123456789abcdef", 2),
		"github_" + "pat_" + strings.Repeat("A1b2", 5) + "Cd" + "_" + strings.Repeat("x9Y8", 14) + "zZ1",
		"npm" + "_" + strings.Repeat("a", 30) + "1yLcDB",
		"sk-ant-" + "api03-" + strings.Repeat("aB3", 31) + "AA",
		"sk-ant-" + "admin01-" + strings.Repeat("aB3", 31) + "AA",
		"sk-" + "proj-" + strings.Repeat("aB3_-x", 26),
		"sk-" + strings.Repeat("aB3Zq", 4) + "T3Blbk" + "FJ" + strings.Repeat("9xY0w", 4),
		"gl" + "rt-" + strings.Repeat("aB3_-", 4),
		"GR" + "1348941" + strings.Repeat("aB3_-", 4),
		"gl" + "dt-" + strings.Repeat("aB3_-", 4),
		"gl" + "ft-" + strings.Repeat("aB3_-", 4),
		"gl" + "soat-" + strings.Repeat("aB3_-", 4),
		"gl" + "ptt-" + strings.Repeat("0123456789abcdef", 3)[:40],
		"gl" + "cbt-" + "64" + "_" + strings.Repeat("aB3_-", 4),
		"xa" + "pp-1-" + "A0123456789-1234567890123-" + strings.Repeat("0123456789abcdef", 4),
		"AccountName=" + "mystorage01;" + "AccountKey=" + strings.Repeat("aB3+/x", 14) + "Qz" + "==",
		"abc" + "8Q~" + strings.Repeat("xY9_~.-z", 4) + "Ab",
		"GOC" + "SPX-" + strings.Repeat("aB3_-z9", 4),
		"hv" + "s." + strings.Repeat("aB3_-z", 4),
		"hv" + "b." + strings.Repeat("aB3_-z", 20),
		"aB3dE6gH9jK2mN" + ".atlas" + "v1." + strings.Repeat("xY9_=-z", 9) + "Ab3Cd",
		"dckr" + "_pat_" + strings.Repeat("aB3_-z9", 3) + "Qw7Er6",
		"hf" + "_" + strings.Repeat("aB3xY9Zq", 4) + "Lm",
		"S" + "G." + strings.Repeat("aB3_-z9", 3) + "Q" + "." + strings.Repeat("xY9-_", 8) + "Lm7",
		"rk_" + "live_" + strings.Repeat("aB3", 8),
		"wh" + "sec_" + strings.Repeat("aB3xY9Zq", 4),
		"AGE-SECRET-" + "KEY-1" + strings.Repeat("QZ2X8", 10) + "ACDEF" + "GHJ",
		"sh" + "pat_" + strings.Repeat("0123456789abcdef", 2),
		"do" + "p_v1_" + strings.Repeat("0123456789abcdef", 4),
		"AT" + "ATT3" + strings.Repeat("xFf_9-", 30) + "aB3=Cd",
		"gl" + "sa_" + strings.Repeat("aB3xY9Zq", 4) + "_" + "0a1b2c3d",
		"gl" + "c_" + strings.Repeat("eyJvIjoiMTIz", 8) + "==",
		"PM" + "AK-" + strings.Repeat("0123456789abcdef", 2)[:24] + "-" + strings.Repeat("0123456789abcdef", 4)[:34],
		"li" + "n_api_" + strings.Repeat("aB3xY9Zq", 5),
		"NR" + "AK-" + strings.Repeat("A1B2C3Z9", 3) + "XY7",
		"sn" + "trys_" + strings.Repeat("eyJpYXQiOjE2+/=_", 5),
		"sn" + "tryu_" + strings.Repeat("0123456789abcdef", 4),
		"https://discord.com/api/" + "webhooks/" + "123456789012345678/" + strings.Repeat("aB3_-x", 11),
		"https://contoso.webhook.office.com/" + "webhookb2/" + "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f" + "@" + "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f" + "/IncomingWebhook/" + strings.Repeat("0123456789abcdef", 2) + "/" + "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f",
		"sq" + "0atp-" + strings.Repeat("aB3_-z9", 3) + "Q",
		"sq" + "0csp-" + strings.Repeat("aB3_-z9", 6) + "Q",
		"ps" + "cale_tkn_" + strings.Repeat("aB3_.-x9", 4),
		"sb" + "p_" + strings.Repeat("0123456789abcdef", 4)[:40],
		"dp" + ".pt." + strings.Repeat("aB3xY9Zq", 5),
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", // public example from jwt.io
		"dp.st." + "dev." + strings.Repeat("aB3xY9Zq", 5),
		"dp.said." + strings.Repeat("aB3xY9Zq", 5),
		"gl" + "oas-" + strings.Repeat("aB3xY9Zq", 5),
		"gl" + "jsrt-" + strings.Repeat("aB3xY9Zq", 5),
		"gl" + "imt-" + strings.Repeat("aB3xY9Zq", 5),
		"gl" + "agent-" + strings.Repeat("aB3xY9Zq", 5),
		"gl" + "wt-" + strings.Repeat("aB3xY9Zq", 5),
		"gl" + "ffct-" + strings.Repeat("aB3xY9Zq", 5),
		"gl" + "hcat-" + strings.Repeat("aB3xY9Zq", 5),
		"gl" + "rtr-" + strings.Repeat("aB3xY9Zq", 5),
		"xoxe" + ".xoxb-1-" + strings.Repeat("aB3xY9Zq", 5),
		"xw" + "fp-" + strings.Repeat("aB3xY9Zq", 5),
		"hv" + "r." + strings.Repeat("aB3xY9Zq", 5),
		"sntry" + "m_" + strings.Repeat("aB3xY9Zq", 5) + "+/=" + strings.Repeat("aB3xY9Zq", 5),
		"sb_" + "secret_" + strings.Repeat("aB3xY9Zq", 5),
		"ghs_" + "123456_" + "eyJhbGciOiJSUzI1NiJ9." + strings.Repeat("aB3xY9Zq", 5) + "." + strings.Repeat("aB3xY9Zq", 5),
		"AGE-SECRET-KEY-" + "PQ-1XX76JRALNLXDMEW0CRK45QMCCH4X06SE84UN3VPM33W6HWDX0H3SK3ZQFR",
		"hf_" + "oauth_" + strings.Repeat("aB3xY9Zq", 5),
		"sk_" + "org_live_" + strings.Repeat("aB3xY9Zq", 5),
		"https://discord.com/api/v10/webhooks/" + "223704706495545344/" + strings.Repeat("aB3xY9Zq", 5) + strings.Repeat("aB3xY9Zq", 5),
		"gs" + "k_" + strings.Repeat("aB3xY9Zq", 6) + "aB3x",
		"xa" + "i-" + strings.Repeat("aB3xY9Zq", 10),
		"sk-" + "or-v1-" + strings.Repeat("0123456789abcdef", 4),
		"nv" + "api-" + strings.Repeat("aB3_-xY9", 8),
		"r8" + "_" + strings.Repeat("aB3xY9Zq", 4) + "aB-x9",
		"pc" + "sk_" + "4Xyz9" + "_" + strings.Repeat("aB3xY9Zq", 7) + "aB3xY9Z",
		"sk-" + "lf-" + "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f",
		"pk-" + "lf-" + "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f",
		"wandb" + "_v1_" + strings.Repeat("aB3xY9Zq", 3) + "aB3" + "_" + strings.Repeat("aB3xY9Zq", 6) + "a",
		"api" + "_org_" + strings.Repeat("aB3xY9Zq", 4) + "Lm",
		"bk" + "ua_" + strings.Repeat("a1b2c3d4", 5),
		"CCI" + "PAT_" + strings.Repeat("aB3xY9Zq", 2) + "aB3xY9" + "_" + strings.Repeat("0123456789abcdef", 2) + "01234567",
		"AT" + "BB" + strings.Repeat("aB3xY9Zq", 4),
		"BB" + "DC-" + strings.Repeat("aB3+/xY9", 5) + "Qw7e",
		"pu" + "l-" + strings.Repeat("0123456789abcdef", 2) + "01234567",
		"pn" + "u_" + strings.Repeat("aB3xY9Zq", 4) + "aB3x",
		"sq" + "co_" + strings.Repeat("aB3xY9Zq", 7) + "aB3",
		"sg" + "p_" + strings.Repeat("0123456789abcdef", 1) + "_" + strings.Repeat("0123456789abcdef", 2) + "01234567",
		"sl" + "k_" + strings.Repeat("0123456789abcdef", 4),
		"Fly" + "V1 fm2_" + strings.Repeat("lJPE+/=,_-aB3xY9", 8),
		"HR" + "KU-AA" + strings.Repeat("aB3_-xY9", 7) + "aB",
		"ts" + "key-auth-" + "kABCDEF1CNTRL" + "-" + strings.Repeat("aB3xY9Zq", 4),
		strings.Repeat("aB3+/xY9", 5) + "Qw" + "+ACR" + "aB3xY9",
		"kp" + "at_" + strings.Repeat("aB3xY9Zq", 6) + "a",
		"LT" + "AI" + "5tXgRPqwF1DhBf6Q1uZ5",
		"cf" + "k_" + strings.Repeat("aB3xY9Zq", 5) + "0123abcd",
		"ya" + "29." + strings.Repeat("aB3_-xY9", 5) + "aB",
		"3M" + "VG9" + strings.Repeat("aB3.xY9+/=Zq", 7) + "Ab",
		"fi" + "gp_" + strings.Repeat("aB3_-xY9", 5) + "Ab3Q",
		"CF" + "PAT-" + strings.Repeat("aB3_-xY9", 5) + "Ab3",
		"gb" + "_api_" + strings.Repeat("aB3xY9Zq", 5),
		"rd" + "me_" + strings.Repeat("a1b2c3d4", 8) + "a1b2c3",
		"tf" + "p_" + strings.Repeat("aB3xY9Zq", 5) + "_" + "aB3x",
		"lo" + "ops_ak_" + strings.Repeat("aB3xY9Zq", 6) + "_" + "aB3xY9",
		"ph" + "x_" + strings.Repeat("aB3xY9Zq", 5) + "aB3",
		"ro" + "otly_" + strings.Repeat("0123456789abcdef", 4),
		"rz" + "p_live_" + "aB3xY9ZqLm7Kp2",
		"FLW" + "SECK-" + strings.Repeat("a1b2c3d4", 4) + "-X",
		"sq" + "0idp-" + strings.Repeat("aB3_-xY9", 2) + "aB3x9Q",
		"https://hooks.zapier.com/" + "hooks/catch/" + "1234567/" + "abc12de",
		"ai" + "o_" + strings.Repeat("aB3xY9Zq", 3) + "aB3x",
	}
	return strings.Join(lines, "\n") + "\n"
}

func Test_corpus_contains_match_for_every_pattern(t *testing.T) {
	content := []byte(corpus())
	for _, pattern := range BasicPattern {
		require.NotEmpty(t, pattern.GetMatches("", content), "no sample in corpus for %q", pattern.GetPatternName())
	}
}

func Test_prefilter_does_not_change_findings(t *testing.T) {
	content := corpus()
	expected := findings(detectorWithoutPrefilter(), content)
	require.NotEmpty(t, expected)
	require.Equal(t, expected, findings(NewRegexDetector(), content))

	// keywords are compared case-insensitively
	upper := strings.ToUpper(content)
	require.Equal(t, findings(detectorWithoutPrefilter(), upper), findings(NewRegexDetector(), upper))
	lower := strings.ToLower(content)
	require.Equal(t, findings(detectorWithoutPrefilter(), lower), findings(NewRegexDetector(), lower))
}

func Test_prefilter_does_not_change_findings_per_line(t *testing.T) {
	// a single line contains the keyword of only one pattern, so most patterns are skipped
	for _, line := range strings.Split(corpus(), "\n") {
		require.Equal(t, findings(detectorWithoutPrefilter(), line), findings(NewRegexDetector(), line), line)
	}
}

func Test_every_keyword_pattern_match_contains_keyword(t *testing.T) {
	// the full regex match (group 0) must contain a keyword, otherwise the prefilter could drop findings
	content := []byte(corpus())
	for _, pattern := range BasicPattern {
		simplePattern, ok := pattern.(*patterns.SimpleRegexPattern)
		if !ok || len(simplePattern.GetKeywords()) == 0 {
			continue
		}
		for _, expression := range simplePattern.RegexPattern {
			for _, match := range expression.FindAllFullMatches(content) {
				lowered := patterns.ToLowerASCII(match)
				found := false
				for _, keyword := range simplePattern.GetKeywords() {
					if bytes.Contains(lowered, []byte(keyword)) {
						found = true
						break
					}
				}
				require.True(t, found, "match %q of %q contains no keyword", match, pattern.GetPatternName())
			}
		}
	}
}

func Test_file_without_keywords_has_no_findings(t *testing.T) {
	content := strings.Repeat("func main() { fmt.Println(\"hello world\") }\n", 1000)
	require.Empty(t, findings(NewRegexDetector(), content))
}

func Test_empty_and_binary_files(t *testing.T) {
	require.Empty(t, findings(NewRegexDetector(), ""))
	binary := []byte{0x00, 0xff, 0xfe, 'G', 'H', 'P', '_', 0x80, 0xc3}
	output := &collectingOutput{}
	require.NoError(t, NewRegexDetector().Check(output, testFile{content: binary}))
	require.Empty(t, output.findings)
}

func Test_add_pattern_does_not_modify_basic_patterns(t *testing.T) {
	numberOfBasicPatterns := len(BasicPattern)
	detector := NewRegexDetector()
	detector.AddPattern(patterns.NewSimpleRegexPattern("custom", interfaces.FindingSeverityLow, interfaces.FindingConfidenceLow))
	require.Len(t, BasicPattern, numberOfBasicPatterns)
	require.Len(t, NewRegexDetector().patterns, numberOfBasicPatterns)
}

// customPattern implements only the Pattern interface, like patterns of users of this module
type customPattern struct{}

func (customPattern) GetPatternName() string { return "custom" }
func (customPattern) GetMatches(_ string, file []byte) []string {
	if bytes.Contains(file, []byte("needle")) {
		return []string{"needle"}
	}
	return nil
}
func (customPattern) GetSeverity() interfaces.FindingSeverity {
	return interfaces.FindingSeverityLow
}
func (customPattern) GetConfidence() interfaces.FindingConfidence {
	return interfaces.FindingConfidenceLow
}
func (customPattern) PerformQualityCheck(f interfaces.Finding, _ interfaces.LoadedFile, _ interfaces.LlmConnector) interfaces.Finding {
	return f
}

func Test_patterns_without_keywords_are_always_evaluated(t *testing.T) {
	detector := &Detector{}
	detector.AddPattern(customPattern{})
	detector.AddPattern(patterns.NewSimpleRegexPattern("custom without keywords and expressions", interfaces.FindingSeverityLow, interfaces.FindingConfidenceLow))
	require.Equal(t, []string{"custom | needle"}, findings(detector, "a needle in a haystack"))
}

func Test_detector_is_safe_for_concurrent_use(t *testing.T) {
	detector := NewRegexDetector()
	content := []byte(corpus())
	expected := findings(detectorWithoutPrefilter(), string(content))
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			output := &collectingOutput{}
			_ = detector.Check(output, testFile{content: content})
			require.Equal(t, expected, output.sortedFindings())
		}()
	}
	wg.Wait()
}

func Test_tokens_with_invalid_checksum_are_not_reported(t *testing.T) {
	valid := "ghp_" + strings.Repeat("A1b2C3", 5) + "1vFUtT"
	placeholder := "ghp_" + strings.Repeat("x", 36)
	npmPlaceholder := "npm" + "_" + strings.Repeat("x", 36)
	result := findings(NewRegexDetector(), valid+"\n"+placeholder+"\n"+npmPlaceholder+"\n")
	require.Equal(t, []string{"GitHub - Personal Access Token | " + valid}, result)
}
