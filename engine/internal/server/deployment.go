// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/bsikar/ra8-ci/engine/internal/hilstore"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"gopkg.in/yaml.v3"
)

var boardRepositoryPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,98}/[A-Za-z0-9_.-]{1,100}$`)
var probeSerialPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

type DeploymentTarget struct {
	EmulatorTarget string `yaml:"emulator_target"`
	ProbeSerial    string `yaml:"probe_serial"`
}

type Deployment struct {
	Version                   int                         `yaml:"version"`
	BoardRepositories         map[string]string           `yaml:"board_repositories"`
	Targets                   map[string]DeploymentTarget `yaml:"targets"`
	workerSources             *store.WorkerSourcePolicy
	HILArtifacts              *hilstore.Store `yaml:"-"`
	HILUploadKey              []byte          `yaml:"-"`
	HILUploadAllowedRefs      []string        `yaml:"-"`
	DashboardConfigDir        string          `yaml:"-"`
	DashboardGitHubOwner      string          `yaml:"-"`
	DashboardEnableProbes     bool            `yaml:"-"`
	DashboardCacheMetricsFile string          `yaml:"-"`
	DashboardCacheMetricsURL  string          `yaml:"-"`
	DashboardCacheTokenFile   string          `yaml:"-"`
	DashboardCacheCAFile      string          `yaml:"-"`
	DashboardMCPHealthURL     string          `yaml:"-"`
	DashboardMCPHealthCAFile  string          `yaml:"-"`
}

// loadBoardRepositories reads an optional versioned deployment declaration.
// An absent file or an empty map disables board access.
func loadBoardRepositories(path string) (map[string]string, error) {
	config, err := LoadDeployment(path)
	return config.BoardRepositories, err
}

// LoadDeployment validates repository bindings and optional target profiles.
func LoadDeployment(path string) (Deployment, error) {
	var config Deployment
	if path == "" {
		return config, nil
	}
	const maxBytes = 64 << 10
	info, err := os.Stat(path)
	if err != nil {
		return config, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return config, errors.New("deployment file must be a regular file of at most 64 KiB")
	}
	file, err := os.Open(path)
	if err != nil {
		return config, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil || len(data) > maxBytes {
		return config, errors.New("cannot read bounded deployment file")
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var document struct {
		Deployment          `yaml:",inline"`
		WorkerSourceCommits yaml.Node `yaml:"worker_source_commits"`
	}
	if err := decoder.Decode(&document); err != nil {
		return Deployment{}, errors.New("invalid deployment YAML")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return Deployment{}, errors.New("deployment file must contain exactly one YAML document")
	}
	config = document.Deployment
	if document.WorkerSourceCommits.Kind != 0 {
		commits := make(map[string][]string)
		if document.WorkerSourceCommits.Kind != yaml.MappingNode ||
			document.WorkerSourceCommits.Decode(&commits) != nil {
			return Deployment{}, errors.New("worker_source_commits must be a map of repositories to commit lists")
		}
		policy, err := store.NewWorkerSourcePolicy("", commits)
		if err != nil {
			return Deployment{}, err
		}
		config.workerSources = &policy
	}
	if config.Version != 1 || config.BoardRepositories == nil {
		return Deployment{}, errors.New("deployment file requires version 1 and a board_repositories map")
	}
	for id, repository := range config.BoardRepositories {
		if !validHTTPBoardID(id) || !boardRepositoryPattern.MatchString(repository) {
			return Deployment{}, errors.New("deployment file includes an invalid board ID or repository")
		}
	}
	serials := make(map[string]struct{}, len(config.Targets))
	for boardID, target := range config.Targets {
		if _, bound := config.BoardRepositories[boardID]; !bound ||
			!validHTTPBoardID(target.EmulatorTarget) || !probeSerialPattern.MatchString(target.ProbeSerial) {
			return Deployment{}, errors.New("deployment file includes an invalid or unbound target profile")
		}
		serial := strings.ToLower(target.ProbeSerial)
		if _, duplicate := serials[serial]; duplicate {
			return Deployment{}, errors.New("deployment file assigns a probe serial to multiple boards")
		}
		serials[serial] = struct{}{}
	}
	return config, nil
}
