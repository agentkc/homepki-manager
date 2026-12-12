package main

import (
	"bytes"
	"encoding/json"
	"io"
	"unicode/utf8"
)

// infrastructureExactObject follows the protected DNS
// configuration parser's exact-key validation pattern.
func infrastructureExactObject(
	data []byte,
	required ...string,
) (map[string]json.RawMessage, error) {
	return infrastructureObject(data, required, nil)
}

func infrastructureObject(
	data []byte,
	required []string,
	optional []string,
) (map[string]json.RawMessage, error) {
	if !utf8.Valid(data) {
		return nil, errInfrastructureConfig
	}

	allowed := make(map[string]bool, len(required))

	for _, key := range required {
		allowed[key] = true
	}

	for _, key := range optional {
		allowed[key] = true
	}

	fields := make(map[string]json.RawMessage)
	decoder := json.NewDecoder(bytes.NewReader(data))

	token, err := decoder.Token()

	if err != nil || token != json.Delim('{') {
		return nil, errInfrastructureConfig
	}

	for decoder.More() {
		token, err := decoder.Token()

		key, ok := token.(string)

		if err != nil || !ok || !allowed[key] {
			return nil, errInfrastructureConfig
		}

		if _, duplicate := fields[key]; duplicate {
			return nil, errInfrastructureConfig
		}

		var raw json.RawMessage

		if err := decoder.Decode(&raw); err != nil {
			return nil, errInfrastructureConfig
		}

		if bytes.Equal(
			bytes.TrimSpace(raw),
			[]byte("null"),
		) {
			return nil, errInfrastructureConfig
		}

		fields[key] = raw
	}

	token, err = decoder.Token()

	if err != nil || token != json.Delim('}') {
		return nil, errInfrastructureConfig
	}

	if _, err := decoder.Token(); err != io.EOF {
		return nil, errInfrastructureConfig
	}

	for _, key := range required {
		if _, present := fields[key]; !present {
			return nil, errInfrastructureConfig
		}
	}

	return fields, nil
}

func validateInfrastructureJSON(data []byte) error {
	if len(data) == 0 ||
		len(data) > infrastructureConfigMaxBytes {
		return errInfrastructureConfig
	}

	root, err := infrastructureObject(
		data,
		[]string{"schema_version", "targets"},
		[]string{"trust_profiles", "ssh_profiles"},
	)

	if err != nil {
		return errInfrastructureConfig
	}

	if raw, present := root["trust_profiles"]; present {
		if err := validateInfrastructureTrustProfilesJSON(
			raw,
		); err != nil {
			return errInfrastructureConfig
		}
	}

	if raw, present := root["ssh_profiles"]; present {
		if err := validateInfrastructureSSHProfilesJSON(
			raw,
		); err != nil {
			return errInfrastructureConfig
		}
	}

	var targets []json.RawMessage

	if err := json.Unmarshal(
		root["targets"],
		&targets,
	); err != nil || targets == nil ||
		len(targets) > 1000 {
		return errInfrastructureConfig
	}

	for _, target := range targets {
		fields, err := infrastructureObject(
			target,
			[]string{
				"id",
				"name",
				"enabled",
				"hostname",
				"port",
				"provider",
				"renew_before_hours",
			},
			[]string{"trust_profile"},
		)

		if err != nil {
			return errInfrastructureConfig
		}

		if raw, present := fields["trust_profile"]; present {
			var id string

			if json.Unmarshal(raw, &id) != nil ||
				!infrastructureIDPattern.MatchString(id) {
				return errInfrastructureConfig
			}
		}
	}

	return nil
}
