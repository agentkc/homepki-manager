package main

import (
	"bytes"
	"encoding/json"
	"io"
	"unicode/utf8"
)

const infrastructureMaxTrustProfiles = 64

// validateInfrastructureTrustProfile validates metadata
// without reading CA files or loading system trust.
func validateInfrastructureTrustProfile(
	profile infrastructureTrustProfile,
) error {
	switch profile.Mode {
	case infrastructureTrustSystem:
		if profile.CABundleFile != "" {
			return errInfrastructureTrust
		}

	case infrastructureTrustPrivate,
		infrastructureTrustCombined:
		if !validInfrastructureConfigPath(
			profile.CABundleFile,
		) {
			return errInfrastructureTrust
		}

	default:
		return errInfrastructureTrust
	}

	return nil
}

func validateInfrastructureTrustProfiles(
	profiles map[string]infrastructureTrustProfile,
) error {
	if len(profiles) > infrastructureMaxTrustProfiles {
		return errInfrastructureConfig
	}

	for id, profile := range profiles {
		if id == "system" ||
			!infrastructureIDPattern.MatchString(id) {
			return errInfrastructureConfig
		}

		if err := validateInfrastructureTrustProfile(
			profile,
		); err != nil {
			return errInfrastructureConfig
		}
	}

	return nil
}

// validateInfrastructureTrustProfilesJSON validates
// dynamic profile names and exact profile fields.
func validateInfrastructureTrustProfilesJSON(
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
			id == "system" ||
			seen[id] ||
			!infrastructureIDPattern.MatchString(id) {
			return errInfrastructureConfig
		}

		seen[id] = true

		if len(seen) > infrastructureMaxTrustProfiles {
			return errInfrastructureConfig
		}

		var raw json.RawMessage

		if err := decoder.Decode(&raw); err != nil {
			return errInfrastructureConfig
		}

		if _, err := infrastructureExactObject(
			raw,
			"mode",
			"ca_bundle_file",
		); err != nil {
			return errInfrastructureConfig
		}

		var profile infrastructureTrustProfile

		if json.Unmarshal(raw, &profile) != nil ||
			validateInfrastructureTrustProfile(profile) != nil {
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

// findInfrastructureTrustProfile resolves an explicitly
// selected trust profile. Unknown profiles never fall back
// to system trust.
func findInfrastructureTrustProfile(
	config infrastructureConfig,
	id string,
) (infrastructureTrustProfile, error) {
	if err := validateInfrastructureTrustProfiles(
		config.TrustProfiles,
	); err != nil {
		return infrastructureTrustProfile{}, err
	}

	if id == "system" {
		return infrastructureTrustProfile{
			Mode: infrastructureTrustSystem,
		}, nil
	}

	profile, found := config.TrustProfiles[id]

	if !found {
		return infrastructureTrustProfile{},
			errInfrastructureTrust
	}

	return profile, nil
}
