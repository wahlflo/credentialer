package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func ShopifyAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Shopify - Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("shpat_", "shpca_", "shppa_", "shpss_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("shp(?:at|ca|pa|ss)_[a-zA-Z0-9]{32,}"), 0)
	return pattern
}
