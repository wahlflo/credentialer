package pkg

import (
	"strings"
)

// ExtensionFilter decides if a file should be ignored based on its file extension.
type ExtensionFilter struct {
	ignoredExtensions map[string]struct{}
}

// NewExtensionFilter creates a filter from a comma separated list of file extensions like
// ".exe,.dll,zip,.tar.gz". Extensions are compared case-insensitively, the leading dot is optional.
func NewExtensionFilter(commaSeparatedExtensions string) *ExtensionFilter {
	filter := &ExtensionFilter{ignoredExtensions: make(map[string]struct{})}
	for _, extension := range strings.Split(commaSeparatedExtensions, ",") {
		extension = strings.ToLower(strings.TrimSpace(extension))
		extension = strings.TrimLeft(extension, ".")
		if extension != "" {
			filter.ignoredExtensions["."+extension] = struct{}{}
		}
	}
	return filter
}

// IsEmpty reports if the filter ignores no extension at all.
func (filter *ExtensionFilter) IsEmpty() bool {
	return len(filter.ignoredExtensions) == 0
}

// IsIgnored reports if the file name ends with one of the ignored extensions.
// Multi part extensions like ".tar.gz" are supported.
func (filter *ExtensionFilter) IsIgnored(filename string) bool {
	if len(filter.ignoredExtensions) == 0 {
		return false
	}
	lowered := strings.ToLower(filename)
	// check every suffix which starts with a dot, e.g. for "a.tar.gz": ".tar.gz" and ".gz"
	for i := 1; i < len(lowered); i++ {
		if lowered[i] == '.' {
			if _, ignored := filter.ignoredExtensions[lowered[i:]]; ignored {
				return true
			}
		}
	}
	return false
}
