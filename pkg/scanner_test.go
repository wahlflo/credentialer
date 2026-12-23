package pkg

import (
	"archive/zip"
	"bytes"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/wahlflo/credentialer/pkg/archives"
	"github.com/wahlflo/credentialer/pkg/detectors"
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

func (o *collectingOutput) locations() []string {
	o.mutex.Lock()
	defer o.mutex.Unlock()
	result := make([]string, 0, len(o.findings))
	for _, f := range o.findings {
		result = append(result, f.GetFile().GetFilepath()+" | "+f.GetName())
	}
	return result
}

type testQueuedFile struct {
	path string
}

func (f testQueuedFile) GetFilename() string { return filepath.Base(f.path) }
func (f testQueuedFile) GetFilepath() string { return f.path }

func writeZipFile(t *testing.T, path string, entries map[string]string, encrypted ...string) {
	buffer := &bytes.Buffer{}
	writer := zip.NewWriter(buffer)
	for name, content := range entries {
		header := &zip.FileHeader{Name: name, Method: zip.Deflate}
		for _, encryptedName := range encrypted {
			if encryptedName == name {
				header.Flags |= 0x1
			}
		}
		entryWriter, err := writer.CreateHeader(header)
		require.NoError(t, err)
		_, err = entryWriter.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	require.NoError(t, os.WriteFile(path, buffer.Bytes(), 0600))
}

// runScanner scans the given files and returns the findings and the paths reported as not scannable
func runScanner(t *testing.T, inspectArchives bool, paths ...string) (*collectingOutput, []string) {
	queue := make(chan interfaces.File, len(paths))
	for _, path := range paths {
		queue <- testQueuedFile{path: path}
	}
	close(queue)

	output := &collectingOutput{}
	scanner := NewScanner(queue, output, nil)
	for _, detector := range detectors.LoadBasicDetectors() {
		scanner.AddDetector(detector)
	}
	if inspectArchives {
		scanner.SetOptionInspectArchives(archives.DefaultOptions())
	}
	scanner.SetOptionLogFilesWhichCouldNotBeScanned()

	errorFiles := make([]string, 0)
	errorFilesDone := make(chan struct{})
	go func() {
		for path := range scanner.GetFilesWhichCouldNotBeScanned() {
			errorFiles = append(errorFiles, path)
		}
		close(errorFilesDone)
	}()

	scanner.StartScanning(2)
	deadline := time.Now().Add(30 * time.Second)
	for scanner.IsRunning() {
		require.True(t, time.Now().Before(deadline), "scanner did not finish")
		time.Sleep(5 * time.Millisecond)
	}
	close(scanner.GetFilesWhichCouldNotBeScanned())
	<-errorFilesDone
	require.Equal(t, len(paths), scanner.GetNumberOfFilesScanned())
	return output, errorFiles
}

func githubToken() string {
	// fake token with a valid checksum (CRC32 of the entropy in base62), otherwise the quality check drops it
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	entropy := strings.Repeat("credentialerTest", 2)[:30]
	value := crc32.ChecksumIEEE([]byte(entropy))
	checksum := make([]byte, 6)
	for i := 5; i >= 0; i-- {
		checksum[i] = alphabet[value%62]
		value /= 62
	}
	return "ghp" + "_" + entropy + string(checksum)
}

func Test_Scanner_finds_secrets_in_archives_only_if_enabled(t *testing.T) {
	directory := t.TempDir()
	archivePath := filepath.Join(directory, "backup.zip")
	writeZipFile(t, archivePath, map[string]string{
		"project/deploy.sh": "#!/bin/sh\r\nexport GITHUB_TOKEN=" + githubToken() + "\r\n",
		"project/readme.md": "nothing to see",
	})

	output, _ := runScanner(t, false, archivePath)
	for _, location := range output.locations() {
		require.NotContains(t, location, archives.PathSeparator)
	}

	output, errorFiles := runScanner(t, true, archivePath)
	require.Empty(t, errorFiles)
	found := false
	for _, location := range output.locations() {
		if strings.HasPrefix(location, archivePath+"!/project/deploy.sh | ") && strings.Contains(location, "GitHub") {
			found = true
		}
	}
	require.True(t, found, "findings: %v", output.locations())
}

func Test_Scanner_reports_password_protected_archive_entries(t *testing.T) {
	directory := t.TempDir()
	archivePath := filepath.Join(directory, "secret.zip")
	writeZipFile(t, archivePath, map[string]string{
		"encrypted.txt": "x",
		"plain.txt":     "token " + githubToken(),
	}, "encrypted.txt")

	output, errorFiles := runScanner(t, true, archivePath)

	require.Equal(t, []string{archivePath + "!/encrypted.txt"}, errorFiles)
	require.NotEmpty(t, output.locations())
	for _, location := range output.locations() {
		require.NotContains(t, location, "encrypted.txt")
	}
}

func Test_Scanner_detects_interesting_file_names_in_archives(t *testing.T) {
	directory := t.TempDir()
	archivePath := filepath.Join(directory, "home.zip")
	writeZipFile(t, archivePath, map[string]string{"user/.ssh/id_rsa": "not a real key"})

	output, _ := runScanner(t, true, archivePath)

	found := false
	for _, location := range output.locations() {
		if strings.HasPrefix(location, archivePath+"!/user/.ssh/id_rsa | ") {
			found = true
		}
	}
	require.True(t, found, "findings: %v", output.locations())
}

func Test_Scanner_with_archive_inspection_scans_normal_files(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "deploy.sh")
	require.NoError(t, os.WriteFile(path, []byte("export TOKEN="+githubToken()+"\n"), 0600))

	output, errorFiles := runScanner(t, true, path)

	require.Empty(t, errorFiles)
	require.NotEmpty(t, output.locations())
}
