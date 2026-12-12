package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"unicode/utf8"
)

const infrastructureMaxSSHProfiles = 128

var errInfrastructureSSH = errors.New(
	"infrastructure SSH configuration rejected",
)

var infrastructureSSHUsernamePattern = regexp.MustCompile(
	`^[a-z_][a-z0-9_-]{0,31}$`,
)

// Intentionally exclude spaces, percent expansion,
// shell metacharacters and OpenSSH configuration syntax.
var infrastructureSSHPathPattern = regexp.MustCompile(
	`^/[a-zA-Z0-9_./-]+$`,
)

type infrastructureSSHProfile struct {
	Host           string `json:"host"`
	Port           int    `json:"port"`
	Username       string `json:"username"`
	IdentityFile   string `json:"identity_file"`
	KnownHostsFile string `json:"known_hosts_file"`
}

func validInfrastructureSSHPath(path string) bool {
	return len(path) <= 4096 &&
		validInfrastructureConfigPath(path) &&
		infrastructureSSHPathPattern.MatchString(path)
}

func validateInfrastructureSSHProfile(
	profile infrastructureSSHProfile,
) error {
	if !validInfrastructureHostname(profile.Host) ||
		profile.Port < 1 ||
		profile.Port > 65535 ||
		!infrastructureSSHUsernamePattern.MatchString(
			profile.Username,
		) ||
		!validInfrastructureSSHPath(profile.IdentityFile) ||
		!validInfrastructureSSHPath(profile.KnownHostsFile) ||
		profile.IdentityFile == profile.KnownHostsFile {
		return errInfrastructureSSH
	}

	return nil
}

func validateInfrastructureSSHProfiles(
	profiles map[string]infrastructureSSHProfile,
) error {
	if len(profiles) > infrastructureMaxSSHProfiles {
		return errInfrastructureConfig
	}

	for id, profile := range profiles {
		if !infrastructureIDPattern.MatchString(id) ||
			validateInfrastructureSSHProfile(profile) != nil {
			return errInfrastructureConfig
		}
	}

	return nil
}

func validateInfrastructureSSHProfilesJSON(
	data []byte,
) error {
	if !utf8.Valid(data) {
		return errInfrastructureConfig
	}

	decoder := json.NewDecoder(bytes.NewReader(data))

	token, err := decoder.Token()

	if err != nil || token != json.Delim('{') {
		return errInfrastructureConfig
	}

	seen := make(map[string]bool)

	for decoder.More() {
		token, err := decoder.Token()
		id, ok := token.(string)

		if err != nil || !ok ||
			seen[id] ||
			!infrastructureIDPattern.MatchString(id) {
			return errInfrastructureConfig
		}

		seen[id] = true

		if len(seen) > infrastructureMaxSSHProfiles {
			return errInfrastructureConfig
		}

		var raw json.RawMessage

		if decoder.Decode(&raw) != nil {
			return errInfrastructureConfig
		}

		if _, err := infrastructureExactObject(
			raw,
			"host",
			"port",
			"username",
			"identity_file",
			"known_hosts_file",
		); err != nil {
			return errInfrastructureConfig
		}

		var profile infrastructureSSHProfile

		if json.Unmarshal(raw, &profile) != nil ||
			validateInfrastructureSSHProfile(profile) != nil {
			return errInfrastructureConfig
		}
	}

	token, err = decoder.Token()

	if err != nil || token != json.Delim('}') {
		return errInfrastructureConfig
	}

	if _, err := decoder.Token(); err != io.EOF {
		return errInfrastructureConfig
	}

	return nil
}

// SSH profiles have no implicit default or fallback.
func findInfrastructureSSHProfile(
	config infrastructureConfig,
	id string,
) (infrastructureSSHProfile, error) {
	if err := validateInfrastructureSSHProfiles(
		config.SSHProfiles,
	); err != nil {
		return infrastructureSSHProfile{}, err
	}

	profile, found := config.SSHProfiles[id]

	if !found {
		return infrastructureSSHProfile{},
			errInfrastructureSSH
	}

	return profile, nil
}
