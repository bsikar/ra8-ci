// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"errors"
	"io"
	"os"
	"regexp"

	"gopkg.in/yaml.v3"
)

var boardRepositoryPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,98}/[A-Za-z0-9_.-]{1,100}$`)

// LoadBoardRepositories reads an optional versioned deployment declaration.
// An explicit empty map disables board access. An absent file setting preserves
// legacy deployments during migration.
func LoadBoardRepositories(path string) (map[string]string, error) {
	if path == "" {
		return nil, nil
	}
	const maxBytes = 64 << 10
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, errors.New("deployment file must be a regular file of at most 64 KiB")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil || len(data) > maxBytes {
		return nil, errors.New("cannot read bounded deployment file")
	}
	var config struct {
		Version           int               `yaml:"version"`
		BoardRepositories map[string]string `yaml:"board_repositories"`
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&config); err != nil {
		return nil, errors.New("invalid deployment YAML")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, errors.New("deployment file must contain exactly one YAML document")
	}
	if config.Version != 1 || config.BoardRepositories == nil {
		return nil, errors.New("deployment file requires version 1 and a board_repositories map")
	}
	for id, repository := range config.BoardRepositories {
		if !validHTTPBoardID(id) || !boardRepositoryPattern.MatchString(repository) {
			return nil, errors.New("deployment file includes an invalid board ID or repository")
		}
	}
	return config.BoardRepositories, nil
}
