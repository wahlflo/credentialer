package interesting_file_names

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func loadDefaultPatterns() []Pattern {
	patterns := make([]Pattern, 0)

	patterns = append(patterns, &pattern{
		regexPattern: regexp.MustCompile("\\.key$"),
		fileType:     "File with extension .key containing maybe sensitive information",
		priority:     interfaces.FindingPriorityHigh,
	})

	patterns = append(patterns, &pattern{
		regexPattern: regexp.MustCompile("\\.secret$"),
		fileType:     "File with extension .secret containing maybe sensitive information",
		priority:     interfaces.FindingPriorityHigh,
	})

	patterns = append(patterns, &pattern{
		regexPattern: regexp.MustCompile("\\.private$"),
		fileType:     "File with extension .private containing maybe sensitive information",
		priority:     interfaces.FindingPriorityHigh,
	})

	patterns = append(patterns, &pattern{
		regexPattern: regexp.MustCompile("\\.env$"),
		fileType:     "File with extension .env containing maybe sensitive information",
		priority:     interfaces.FindingPriorityMedium,
	})

	patterns = append(patterns, &pattern{
		regexPattern: regexp.MustCompile("\\.htpasswd$"),
		fileType:     "File with extension .htpasswd containing maybe sensitive information",
		priority:     interfaces.FindingPriorityHigh,
	})

	patterns = append(patterns, &pattern{
		regexPattern: regexp.MustCompile("\\.conf$"),
		fileType:     "File with extension .conf containing maybe sensitive information",
		priority:     interfaces.FindingPriorityInformative,
	})

	patterns = append(patterns, &pattern{
		regexPattern: regexp.MustCompile("\\.config$"),
		fileType:     "File with extension .config containing maybe sensitive information",
		priority:     interfaces.FindingPriorityInformative,
	})

	patterns = append(patterns, &pattern{
		regexPattern: regexp.MustCompile("\\.htaccess$"),
		fileType:     "File with extension .htaccess$ containing maybe sensitive information",
		priority:     interfaces.FindingPriorityLow,
	})

	patterns = append(patterns, &pattern{
		regexPattern: regexp.MustCompile("password"),
		fileType:     "Filename contains string 'password' indicating that is contains passwords",
		priority:     interfaces.FindingPriorityMedium,
	})

	patterns = append(patterns, &pattern{
		regexPattern: regexp.MustCompile("passwd"),
		fileType:     "Filename contains string 'passwd' indicating that is contains passwords",
		priority:     interfaces.FindingPriorityMedium,
	})

	patterns = append(patterns, &pattern{
		regexPattern: regexp.MustCompile("secret"),
		fileType:     "Filename contains string 'secrets' indicating that is contains sensitive information",
		priority:     interfaces.FindingPriorityMedium,
	})

	patterns = append(patterns, &pattern{
		regexPattern: regexp.MustCompile("^shadow-?$"),
		fileType:     "Filename is named 'shadow' indicating that it contains password hashes of a Linux system",
		priority:     interfaces.FindingPriorityHigh,
	})

	patterns = append(patterns, &pattern{
		regexPattern:  regexp.MustCompile("(?i)(^|/)config/sam$"),
		fileType:      "Filename is named 'SAM' indicating that it contains password hashes of a Windows systems",
		priority:      interfaces.FindingPriorityHigh,
		matchFullPath: true,
	})

	patterns = append(patterns, &pattern{
		regexPattern: regexp.MustCompile("^id_(rsa|dsa|ecdsa|ed25519)(_sk)?$"),
		fileType:     "SSH private key file with default name of ssh-keygen",
		priority:     interfaces.FindingPriorityHigh,
	})

	patterns = append(patterns, &pattern{
		regexPattern: regexp.MustCompile("^(\\.git-credentials|[._]netrc|\\.pgpass)$"),
		fileType:     "Credential store file (.git-credentials, .netrc, .pgpass) containing plain text credentials",
		priority:     interfaces.FindingPriorityHigh,
	})

	patterns = append(patterns, &pattern{
		regexPattern: regexp.MustCompile("^(\\.npmrc|\\.pypirc)$"),
		fileType:     "Package manager configuration (.npmrc, .pypirc) which may contain access tokens",
		priority:     interfaces.FindingPriorityMedium,
	})

	patterns = append(patterns, &pattern{
		regexPattern:  regexp.MustCompile("(^|/)\\.aws/credentials$"),
		fileType:      "AWS credentials file",
		priority:      interfaces.FindingPriorityHigh,
		matchFullPath: true,
	})

	patterns = append(patterns, &pattern{
		regexPattern:  regexp.MustCompile("(^|/)\\.docker/config\\.json$"),
		fileType:      "Docker client configuration which may contain registry credentials",
		priority:      interfaces.FindingPriorityHigh,
		matchFullPath: true,
	})

	patterns = append(patterns, &pattern{
		regexPattern:  regexp.MustCompile("(^|/)\\.kube/config$"),
		fileType:      "Kubernetes client configuration (kubeconfig) with cluster credentials",
		priority:      interfaces.FindingPriorityHigh,
		matchFullPath: true,
	})

	patterns = append(patterns, &pattern{
		regexPattern:  regexp.MustCompile("(^|/)gcloud/(application_default_credentials\\.json|credentials\\.db|access_tokens\\.db)$"),
		fileType:      "Google Cloud SDK credentials",
		priority:      interfaces.FindingPriorityHigh,
		matchFullPath: true,
	})

	patterns = append(patterns, &pattern{
		regexPattern: regexp.MustCompile("(?i)\\.(ppk|p12|pfx|jks|keystore|bks|kdb|kdbx)$"),
		fileType:     "Key store, password vault or private key file",
		priority:     interfaces.FindingPriorityHigh,
	})

	patterns = append(patterns, &pattern{
		regexPattern: regexp.MustCompile("(?i)\\.ovpn$"),
		fileType:     "OpenVPN configuration which may contain inline private keys",
		priority:     interfaces.FindingPriorityMedium,
	})

	patterns = append(patterns, &pattern{
		regexPattern: regexp.MustCompile("\\.tfstate(\\.backup)?$"),
		fileType:     "Terraform state file containing resource attributes like generated passwords and keys",
		priority:     interfaces.FindingPriorityHigh,
	})

	patterns = append(patterns, &pattern{
		regexPattern: regexp.MustCompile("(?i)^ntds\\.dit$"),
		fileType:     "Active Directory database containing password hashes of all domain accounts",
		priority:     interfaces.FindingPriorityHigh,
	})

	patterns = append(patterns, &pattern{
		regexPattern:  regexp.MustCompile("(?i)(^|/)config/(system|security)$"),
		fileType:      "Windows registry hive (SYSTEM / SECURITY) needed to decrypt stored password hashes",
		priority:      interfaces.FindingPriorityHigh,
		matchFullPath: true,
	})

	return patterns
}
