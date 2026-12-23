[![Build](https://github.com/wahlflo/credentialer/actions/workflows/build.yml/badge.svg?event=push)](https://github.com/wahlflo/credentialer/actions/workflows/build.yml)
[![Tests](https://github.com/wahlflo/credentialer/actions/workflows/unittests.yml/badge.svg?event=push)](https://github.com/wahlflo/credentialer/actions/workflows/unittests.yml)
![Static Badge](https://img.shields.io/badge/Status-Production-ggreen)


# Credentialer

``Credentialer`` is a tool written in Golang for the task to scan 
large amount of files for sensitive information like private keys,
hardcoded credentials etc.

The output format of the tool can be set to ``json`` or ``csv`` which allows easy post-processing.
Also, the tool allows to resume paused scans. 
Optionally, the content of archives (zip, 7z, tar, gz, xz, ...) and packages (deb, rpm, apk) is scanned as well, without extracting them to disk.

As it is hard to distinguish between real passwords and nonsense and placeholders 
the tool is implemented in such a way that it rather generates a false positive 
than ignoring a real password.
It is advisable to take a closer look at the tool output and filter out 
any obvious false positives if necessary


## Detectors

- Credential Assignments in Code: 
  - Examples: ``password:= "ABC129"`` or ``let mut password = String::from("Hallo");``
  - detection patterns based on file extensions, e.g. ``.go`` for Golang language
- File names which indicate that file contains sensitive information
  - Examples: ``cert.key`` or ``myFile.private``
  - SSH private keys with default names: ``id_rsa``, ``id_dsa``, ``id_ecdsa``, ``id_ed25519`` (without ``.pub``)
  - Credential stores: ``.git-credentials``, ``.netrc`` / ``_netrc``, ``.pgpass``, ``.npmrc``, ``.pypirc``
  - Cloud and container credentials: ``.aws/credentials``, ``.docker/config.json``, ``.kube/config``, Google Cloud SDK credentials
  - Key stores and vaults by extension: ``.ppk``, ``.p12``, ``.pfx``, ``.jks``, ``.keystore``, ``.bks``, ``.kdb``, ``.kdbx``, ``.ovpn``
  - Terraform state files: ``*.tfstate``, ``*.tfstate.backup``
  - Windows / Active Directory: ``NTDS.dit``, registry hives ``config/SYSTEM`` and ``config/SECURITY``
- Alerting on password vaults and key storage files
  - KeePass KDB Database 1.x
  - KeePass KDBX Database 2.x
  - Bouncy Castle BKS V1 Database
  - Bouncy Castle BKS V2 Database
  - JCEKS Keystore
  - JBouncy Castle BCFKS Database
  - PKCS#12 File
- Alerting on patterns via Regex expressions for:
  - Hardcoded Credentials in Commands:
    - Example: ``mysql -u username -p"password" -h hostname database_name`` or ``sshpass -p 'MY PASSWORT' ssh admin@123.123.123.123``
    - Support for commands:
      - ``curl``
      - ``mysql``
      - ``sshpass``
  - Hardcoded Credentials in:
    - Authorization Headers, example: ``Authorization=basic  Asdhuoiads:asduhaiusd``
    - Credentials in URLs, example: ``rdp://username:password@example.com``
  - Password Hashes:
    - Argon2
    - BCrypt
    - MD5
    - SHA256
    - SHA526
  - Private Key Files:
    - in XML format, in PEM format and Putty format
    - detection and finding severity depending on encryption of private key
  - Public Keys
    - which are itself not a security issue but good information together with leaked private keys
  - Detections of hardcoded Tokens:
    - Adafruit IO - API Key
    - age - Encryption Secret Key
    - Alibaba Cloud - AccessKey ID
    - Amazon Marketing Services - Authentication Token
    - Anthropic - Admin API Key
    - Anthropic - API Key
    - Atlassian - API Token
    - AWS - Access Key ID
    - AWS - Secret Key
    - Azure - Container Registry Password
    - Azure - Entra ID (Azure AD) Client Secret
    - Azure - Storage Account Key
    - Bitbucket - App Password
    - Bitbucket Data Center - HTTP Access Token
    - Buildkite - API Access Token
    - CircleCI - Personal API Token
    - Cloudflare - Global API Key
    - Contentful - Personal Access Token
    - DigitalOcean - Access Token
    - Discord - Webhook URL
    - Docker Hub - Access Token
    - Doppler - Token
    - Facebook - Access Token
    - Figma - Personal Access Token
    - Flutterwave - Secret Key
    - Fly.io - Access Token
    - GitBook - API Token
    - GitHub - Fine-grained Personal Access Token
    - GitHub - Personal Access Token
    - GitHub - OAuth Access Token
    - GitHub - App user-to-server Token
    - GitHub - App server-to-server Token
    - GitHub - App refresh token
    - GitLab - CI Build Token
    - GitLab - Deploy Token
    - GitLab - Feed Token
    - GitLab - Personal Access Tokens
    - GitLab - CI/CD Job Token
    - GitLab - Pipeline Trigger Token
    - GitLab - Runner Authentication Token
    - GitLab - Runner Registration Token
    - GitLab - SCIM OAuth Token
    - GitLab - OAuth Application Secret
    - GitLab - Job-scoped Runner Token
    - GitLab - Incoming Mail Token
    - GitLab - Agent for Kubernetes Token
    - GitLab - Workspace Token
    - GitLab - Feature Flags Client Token
    - GitLab - Health Check Access Token
    - Google - OAuth Access Token
    - Google Cloud - API Key
    - Google Cloud - OAuth Client Secret
    - Grafana - Service Account Token
    - Grafana Cloud - API Token
    - Groq - API Key
    - HashiCorp Vault - Batch Token
    - HashiCorp Vault - Recovery Token
    - HashiCorp Vault - Service Token
    - Heroku - API Key
    - Hugging Face - Access Token
    - Hugging Face - Organization API Token
    - Kong Konnect - Access Token
    - Langfuse - Public Key
    - Langfuse - Secret Key
    - Linear - API Key
    - Loops - API Key
    - MailChimp - Access Token
    - Mailgun - Access Token
    - Microsoft Teams - Incoming Webhook URL
    - New Relic - User API Key
    - npm - Access Token
    - NVIDIA - API Key
    - OpenAI - API Key
    - OpenRouter - API Key
    - Pinecone - API Key
    - PlanetScale - Token
    - PostHog - Personal API Key
    - Postman - API Key
    - Prefect - API Key
    - Pulumi - Access Token
    - PyPi - Authentication Token
    - Razorpay - Live Key ID
    - ReadMe - API Key
    - Replicate - API Token
    - Rootly - API Key
    - Salesforce - Connected App Consumer Key
    - SendGrid - API Key
    - Sentry - Organization Auth Token
    - Sentry - User Auth Token
    - Sentry - Service Account Token
    - Shopify - Access Token
    - Slack - App-Level Token
    - Slack - OAuth v2 Bot Access Token
    - Slack - OAuth v2 User Access Token
    - Slack - OAuth v2 Configuration Token
    - Slack - OAuth v2 Refresh Token
    - Slack - Webhook URL
    - Slack - Rotating Bot / App-Level Token
    - Slack - Workflow Token
    - SonarCloud - Token
    - Sourcegraph - Access Token
    - Sourcegraph - Cody Gateway Key
    - Square - Access Token
    - Square - Application ID
    - Square - OAuth Secret
    - Stripe - API Key
    - Stripe - Restricted API Key
    - Stripe - Webhook Signing Secret
    - Supabase - Access Token
    - Supabase - Secret API Key
    - Tailscale - API / Auth Key
    - Telegram - Bot Authentication Token
    - Terraform Cloud / HCP Terraform - API Token
    - Twilio - API Key
    - Typeform - Personal Access Token
    - Weights & Biases - API Key
    - xAI - API Key
    - Zapier - Webhook URL
  - JSON Web Tokens (JWT): reported with severity `low`, issuer and expiration date are added to the finding name
  - Checksum validation: classic GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`) and npm tokens (`npm_`) contain a CRC32 checksum. Tokens with an invalid checksum (e.g. placeholders in documentation) are not reported.

### Something missing?
Do you miss a detector for something, feel free to create a GitHub issue.
In this case please also add how one could detect it (e.g. suggest to provide a regex or file header etc.).
It would be perfect if you also can add a pull-request in case you are capable to make the changes yourself.


## Installation

Install directly from GitHub:
```sh
go install -v github.com/wahlflo/credentialer@latest
```

## Usage
use the ``-help`` flag to view the available parameters:
```
> credentialer.exe -help
Usage of credentialer.bin:
  -archive-max-depth int
        maximum nesting depth of archives within archives, requires -inspect-archives (default 5)
  -archive-max-entry-size int
        maximum decompressed size in MB of a single file within an archive, larger files are skipped, requires -inspect-archives (default 100)
  -archive-max-total-size int
        maximum decompressed size in MB which is read from one archive, protects against archive bombs, requires -inspect-archives (default 4096)
  -debug
        displays debug information
  -failed-log string
        logs files, which could not be scanned, to a file
  -format string
        type of output [text, json, csv], default is text (default "text")
  -help
        shows help information
  -i string
        path to the directory which should be scanned
  -ignore-ext string
        comma separated list of file extensions which are not scanned, e.g. ".exe,.dll,.zip"
  -inspect-archives
        scan the content of archives (zip, 7z, tar, gz, bz2, xz) and packages (deb, rpm, apk, cpio), password protected archives are skipped
  -llm string
        which large language model should be used for fine tuning, possible options: [none, ollama], default is none (default "none")
  -min-confidence string
        only report findings with at least this confidence (how likely a finding is a true positive) [low, medium, high] (default "low")
  -min-severity string
        only report findings with at least this severity (how critical a finding is) [low, medium, high] (default "low")
  -no-color
        don't use ANSI escape color codes in output
  -o string
        output file where findings will be stored, default is standard output
  -ollama-model string
        name of the model which should be used, default is llama3
  -ollama-sessions int
        number of concurrent sessions, default is 1 (default 1)
  -ollama-url string
        URL of the ollama LLM, default value is http://127.0.0.1:11434 (default "http://127.0.0.1:11434")        
  -resume string
        resume scan based on file containing already scanned files
  -s    suppress info messages for a clearer output
  -success-log string
        logs scanned files to a file, needed when you want to resume a paused scan
```

### Ignore file types
Use ``-ignore-ext`` to skip files by extension, e.g. binaries or archives which are not of interest.
Extensions are compared case-insensitively, the leading dot is optional and multi-part extensions like ``.tar.gz`` are supported:
```
credentialer.exe -i repo -ignore-ext ".exe,.dll,.zip,.tar.gz"
```

### Scan the content of archives
With ``-inspect-archives`` the files within archives are scanned as well. This is disabled by default.
```
credentialer.exe -i repo -inspect-archives
```
- Supported formats: ``zip`` (including ``jar``, ``war``, ``apk``, ``docx``, ``xlsx``, ...), ``7z``, ``tar``
  and the compressed formats ``gz``, ``bz2`` and ``xz`` (e.g. ``.tar.gz``, ``.tgz``, ``.tar.xz`` or a single ``config.yml.gz``).
  Archives are recognized by their file header, not by their file extension.
- Supported software packages: ``.deb`` / ``ar`` archives (also ``.udeb``, ``.ipk``, static libraries ``.a``),
  ``.rpm`` (cpio payload with gzip, bzip2, xz or lzma compression), ``cpio`` archives in the newc format (e.g. initramfs images),
  Android ``.apk`` (zip) and Alpine ``.apk`` (concatenated gzip compressed tar streams).
  Entries are reported like ``package.deb!/data.tar.xz!/etc/app/config`` or ``package.rpm!/etc/app/config``.
  Packages with ``zstd`` compression (e.g. current Fedora/RHEL rpms, Ubuntu debs) are logged to the ``-failed-log``.
- Supported compression methods: zip: Store, Deflate, BZip2, LZMA; 7z: Copy, LZMA, LZMA2, Deflate, BZip2 and the x86 BCJ filter.
  Archives in other formats (``rar``, ``zst``, old ``cpio`` formats) or with other methods (e.g. PPMd, BCJ2, Deflate64) are logged to the ``-failed-log``.
- No external dependencies: besides the Go standard library, LZMA/LZMA2 (7z, xz), ar, cpio and rpm are implemented in ``pkg/archives``.
- Archives are **not extracted to disk**: their entries are decompressed one after another in memory, scanned and discarded.
- Archives within archives are scanned recursively up to ``-archive-max-depth`` levels (default 5).
- Findings within archives are reported with the path of the archive and the path within the archive separated by ``!/``,
  e.g. ``C:\backup\website.zip!/config/database.yml`` or ``backup.zip!/logs.tar.gz!/app.log``.
- Password protected archives or entries are skipped and, like entries exceeding the size limits, logged to the ``-failed-log``.
- Protection against archive bombs: files within an archive larger than ``-archive-max-entry-size`` MB (default 100) are skipped and
  at most ``-archive-max-total-size`` MB (default 4096) are decompressed per archive.
- ``-ignore-ext`` also applies to files within archives.

### Severity and Confidence
Every finding is rated with two values, each ``low``, ``medium`` or ``high``:
- **Severity**: how critical the finding is if it is a true positive, e.g. ``high`` for an unencrypted private key or an API token,
  ``medium`` for password hashes or encrypted password vaults and ``low`` for public keys, encrypted private keys or JWTs.
- **Confidence**: how likely the finding is a true positive. Patterns which match a unique structure get a ``high`` confidence,
  e.g. tokens with a fixed prefix like ``ghp_`` or ``sk_live_``, tokens with a valid checksum or private key headers.
  Generic patterns which easily match other values get a ``low`` confidence, e.g. the AWS secret key (any quoted string with 40 characters),
  credential assignments like ``password = ...``, URIs with credentials or file names containing ``password``.

- **Risk Score**: ``severity * confidence`` (1 to 9), it determines the color of a finding on the console:
  red for a high risk (6, 9), magenta for a medium risk (3, 4) and yellow for a low risk (1, 2).

| Severity \ Confidence | low | medium | high |
|-----------------------|-----|--------|------|
| high                  | 3   | 6      | 9    |
| medium                | 2   | 4      | 6    |
| low                   | 1   | 2      | 3    |

Use ``-min-severity`` and ``-min-confidence`` to only report findings reaching these levels (default ``low``: everything is reported):
```
credentialer.exe -i repo -min-confidence medium
credentialer.exe -i repo -min-severity high -min-confidence high
```

### Output Formats
Multiple output formats are supported: ``text``, ``json`` and ``csv``. The default is ``text`` which is ideal
if there are not many findings, and you want to view the findings on the console.
The ``csv`` output has the columns ``severity,confidence,risk_score,finding,value,location`` and is quoted according to RFC 4180
(fields containing commas, quotes or line breaks are enclosed in quotes, quotes are doubled), so values can contain any character.
Colors are only used on the console, files written with ``-o`` never contain color codes.
Use the ``json`` or ``csv`` option to output the findings in a way you can process and filter them easily
after the scan finished.

The default output for the findings is the console but it can also be redirected to a file with the ``-o`` option.


### Example 1
Scan a directory and print out the findings on stdout
```
> credentialer.exe -i repo
[+] start 18 processes to scan for credentials
[+] start loading files which should be scanned
[+] loading files which should be scanned finished
-----------------------------------
New Finding: AWS - Secret Key
Severity: high
Confidence: low
Risk Score: 3
Value: wahlflo/credentialer/pkg/detectors/regex
Location: pkg\detectors\loading_basic_detectors.go
-----------------------------------
-----------------------------------
New Finding: Hardcoded MySql password parameter
Severity: high
Confidence: medium
Risk Score: 6
Value: mysql -u username -p"password"
Location: pkg\detectors\regex\patterns\command_line_parameters\mysql_test.go
-----------------------------------
-----------------------------------
...
```


### Example 2
Scan a directory and write logs to files:

```
> credentialer.exe -i repo -format json -o findings.txt -success-log success.txt -failed-log fails.txt
[+] start loading files which should be scanned
[+] loading files which should be scanned finished
[+] logging scanned files to: success.txt
[+] logging scanned files which could not be scanned to: fails.txt
[+] start 23 processes to scan for credentials
[+] running for 5.0132912s; processed files: 80 / 80; remaining time: 0s
[+] finished scanning
[+] terminating
> cat success.txt
{"confidence":"medium","file_path":"pkg\\detectors\\regex\\patterns\\command_line_parameters\\curl_test.go","name":"Hardcoded MySql password parameter","risk_score":6,"severity":"high","value":"curl -u username:password https://example.com"}
{"confidence":"medium","file_path":"pkg\\detectors\\regex\\patterns\\command_line_parameters\\curl_test.go","name":"Hardcoded MySql password parameter","risk_score":6,"severity":"high","value":"curl -u username:password https://example.com\","}
{"confidence":"low","file_path":"pkg\\detectors\\regex\\patterns\\password_hashes\\BCrypt.go","name":"AWS - Secret Key","risk_score":3,"severity":"high","value":"wahlflo/credentialer/pkg/detectors/regex"}
...
```

### Example 3
Resume a paused / interrupted scan:

```
> credentialer.exe -i repo -format json -o findings.txt -success-log success.txt -failed-log fails.txt --resume .\success.txt
[+] load previous scanned files from file: .\success.txt
[+] loaded 81 previous scanned files
[+] logging scanned files to: success.txt
[+] logging scanned files which could not be scanned to: fails.txt
[+] start 23 processes to scan for credentials
[+] start loading files which should be scanned
[+] loading files which should be scanned finished
[+] running for 5.0081236s; processed files: 0 / 0; remaining time: 0s
[+] finished scanning
[+] terminating
...
```

## Use Ollama to filter out False Positives
The ``Credentialer`` can use a Large Language Model (LLM) to filter out false positives.
The LLM response can be wrong, which can result in real credentials to be filtered out. 
The usage requires an additional setup of ollama on the local system (https://ollama.com/).

The easiest way is to use the docker container of ollama. 
The communication with ollama docker container works through an HTTP api, so you have to expose the API port ``11434`` to the host system:

```sh
docker run -d -p 11434:11434 --name ollama ollama/ollama
```

Then pull the desired LLM which should be used (e.g. llama3):

```sh
docker exec -it ollama ollama pull llama3
```

Now, the LLM is ready :smile: 

To advise ``Credentialer`` to use it you have to specify the flags ``-llm ollama``.

Example with the default settings:
```sh
credentialer.exe -i repo -llm ollama -ollama-sessions 1 -ollama-url "http://127.0.0.1:11434" -ollama-model llama3 
```

**Hint**: the LLM is much master if you can give the docker container access to your GPU. 
As it depends on your setup if and how this is possible, no explanation will be provided here. 


## Use in the Go Module in your project
If you want to use the project in your project you can add the module to your project:

```sh
go get github.com/wahlflo/credentialer@latest
```

```go
package main

import "github.com/wahlflo/credentialer/pkg"

func main(){
	...
	scanner := pkg.NewScanner(filesToScan, yourOutputFormatter)
	scanner.AddDetector(yourBrandNewDetector)
	scanner.StartScanning()
}
```











