package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"regexp"
	"strings"
)

const infrastructureSchemaVersion = 1

const infrastructureConfigMaxBytes = 256 * 1024

var errInfrastructureConfig = errors.New(
	"invalid infrastructure configuration",
)

var infrastructureIDPattern = regexp.MustCompile(
	`^[a-z0-9][a-z0-9_-]{0,63}$`,
)

var infrastructureDNSLabel = regexp.MustCompile(
	`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`,
)

type infrastructureConfig struct {
	SSHProfiles   map[string]infrastructureSSHProfile   `json:"ssh_profiles,omitempty"`
	TrustProfiles map[string]infrastructureTrustProfile `json:"trust_profiles,omitempty"`
	SchemaVersion int                                   `json:"schema_version"`
	Targets       []infrastructureTarget                `json:"targets"`
}

type infrastructureTarget struct {
	TrustProfile     string `json:"trust_profile,omitempty"`
	ID               string `json:"id"`
	Name             string `json:"name"`
	Enabled          bool   `json:"enabled"`
	Hostname         string `json:"hostname"`
	Port             int    `json:"port"`
	Provider         string `json:"provider"`
	RenewBeforeHours int    `json:"renew_before_hours"`
}

func validInfrastructureHostname(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}

	if net.ParseIP(host) != nil {
		return true
	}

	for _, label := range strings.Split(host, ".") {
		if !infrastructureDNSLabel.MatchString(label) {
			return false
		}
	}

	return true
}

func decodeInfrastructureConfig(
	data []byte,
) (infrastructureConfig, error) {
	var config infrastructureConfig

	if len(data) == 0 ||
		len(data) > infrastructureConfigMaxBytes {
		return config, errInfrastructureConfig
	}

	if err := validateInfrastructureJSON(data); err != nil {
		return infrastructureConfig{}, errInfrastructureConfig
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&config); err != nil {
		return infrastructureConfig{}, errInfrastructureConfig
	}

	var extra any

	if err := decoder.Decode(&extra); err != io.EOF {
		return infrastructureConfig{}, errInfrastructureConfig
	}

	if config.SchemaVersion != infrastructureSchemaVersion ||
		config.Targets == nil ||
		len(config.Targets) > 1000 {
		return infrastructureConfig{}, errInfrastructureConfig
	}

	if err := validateInfrastructureTrustProfiles(
		config.TrustProfiles,
	); err != nil {
		return infrastructureConfig{}, errInfrastructureConfig
	}

	if err := validateInfrastructureSSHProfiles(
		config.SSHProfiles,
	); err != nil {
		return infrastructureConfig{}, errInfrastructureConfig
	}

	seen := make(map[string]bool)

	for _, target := range config.Targets {
		if !infrastructureIDPattern.MatchString(target.ID) ||
			seen[target.ID] ||
			strings.TrimSpace(target.Name) == "" ||
			len(target.Name) > 128 ||
			!validInfrastructureHostname(target.Hostname) ||
			target.Port < 1 ||
			target.Port > 65535 ||
			target.RenewBeforeHours < 1 ||
			target.RenewBeforeHours > 8760 {
			return infrastructureConfig{}, errInfrastructureConfig
		}

		// Initial public schema supports inspection only.
		// Privileged providers require separate enrollment.
		if target.Provider != "inventory" {
			return infrastructureConfig{}, errInfrastructureConfig
		}

		if _, _, err := resolveInfrastructureTargetTrust(
			config, target,
		); err != nil {
			return infrastructureConfig{}, errInfrastructureConfig
		}

		seen[target.ID] = true
	}

	return config, nil
}
