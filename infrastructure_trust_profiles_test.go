package main

import (
	"encoding/json"
	"fmt"
	"testing"
)

func infrastructureTrustProfileDocument(
	profiles string,
) []byte {
	return []byte(
		`{"schema_version":1,"targets":[],` +
			`"trust_profiles":` + profiles + `}`,
	)
}

func TestInfrastructureTrustProfilesValid(t *testing.T) {
	config, err := decodeInfrastructureConfig(
		infrastructureTrustProfileDocument(`{
			"public":{
				"mode":"system",
				"ca_bundle_file":""
			},
			"internal":{
				"mode":"private",
				"ca_bundle_file":"/example/internal.pem"
			},
			"hybrid":{
				"mode":"combined",
				"ca_bundle_file":"/example/internal.pem"
			}
		}`),
	)

	if err != nil || len(config.TrustProfiles) != 3 {
		t.Fatal("valid trust profiles rejected")
	}
}

func TestInfrastructureTrustProfilesLegacyConfig(
	t *testing.T,
) {
	config, err := decodeInfrastructureConfig(
		[]byte(`{"schema_version":1,"targets":[]}`),
	)

	if err != nil {
		t.Fatal("existing configuration rejected")
	}

	profile, err := findInfrastructureTrustProfile(
		config, "system",
	)

	if err != nil || profile.Mode != "system" ||
		profile.CABundleFile != "" {
		t.Fatal("built-in system profile unavailable")
	}
}

func TestInfrastructureTrustProfilesEmpty(t *testing.T) {
	config, err := decodeInfrastructureConfig(
		infrastructureTrustProfileDocument(`{}`),
	)

	if err != nil || len(config.TrustProfiles) != 0 {
		t.Fatal("empty profile configuration rejected")
	}
}

func TestInfrastructureTrustProfilesInvalid(
	t *testing.T,
) {
	cases := []string{
		`null`,
		`[]`,
		`true`,
		`{"system":{"mode":"system","ca_bundle_file":""}}`,
		`{"Invalid":{"mode":"system","ca_bundle_file":""}}`,
		`{"bad/name":{"mode":"system","ca_bundle_file":""}}`,
		`{"internal":{"mode":"private","ca_bundle_file":""}}`,
		`{"internal":{"mode":"private","ca_bundle_file":"ca.pem"}}`,
		`{"internal":{"mode":"unknown","ca_bundle_file":""}}`,
		`{"public":{"mode":"system","ca_bundle_file":"/example/ca.pem"}}`,
		`{"public":{"Mode":"system","ca_bundle_file":""}}`,
		`{"public":{"mode":"system"}}`,
		`{"public":{"mode":"system","ca_bundle_file":null}}`,
		`{"public":null}`,
		`{"public":{"mode":"system","mode":"private","ca_bundle_file":""}}`,
		`{"public":{"mode":"system","ca_bundle_file":"","secret":"fixture"}}`,
		`{"public":{"mode":"system","ca_bundle_file":""},"public":{"mode":"system","ca_bundle_file":""}}`,
		`{"public":{"mode":"system","ca_bundle_file":""},"publ\u0069c":{"mode":"system","ca_bundle_file":""}}`,
	}

	for index, profiles := range cases {
		if _, err := decodeInfrastructureConfig(
			infrastructureTrustProfileDocument(profiles),
		); err == nil {
			t.Fatalf("invalid profile case %d accepted", index)
		}
	}
}

func TestInfrastructureTrustProfilesMaximum(
	t *testing.T,
) {
	profiles := make(map[string]infrastructureTrustProfile)

	for i := 0; i < infrastructureMaxTrustProfiles+1; i++ {
		profiles[fmt.Sprintf("profile-%d", i)] =
			infrastructureTrustProfile{
				Mode: infrastructureTrustSystem,
			}
	}

	data, err := json.Marshal(profiles)

	if err != nil {
		t.Fatal(err)
	}

	if _, err := decodeInfrastructureConfig(
		infrastructureTrustProfileDocument(string(data)),
	); err == nil {
		t.Fatal("excessive profile count accepted")
	}
}

func TestInfrastructureTrustProfilesLookup(t *testing.T) {
	config := emptyInfrastructureConfig()

	config.TrustProfiles =
		map[string]infrastructureTrustProfile{
			"internal": {
				Mode:         infrastructureTrustPrivate,
				CABundleFile: "/example/internal.pem",
			},
		}

	profile, err := findInfrastructureTrustProfile(
		config, "internal",
	)

	if err != nil ||
		profile.Mode != infrastructureTrustPrivate ||
		profile.CABundleFile != "/example/internal.pem" {
		t.Fatal("named profile resolution failed")
	}
}

func TestInfrastructureTrustProfilesNoFallback(
	t *testing.T,
) {
	for _, id := range []string{
		"",
		"unknown",
		"SYSTEM",
	} {
		profile, err := findInfrastructureTrustProfile(
			emptyInfrastructureConfig(), id,
		)

		if err == nil || profile.Mode != "" {
			t.Fatal("unknown profile fell back to system trust")
		}
	}
}

func TestInfrastructureTrustProfilesTypedOverride(
	t *testing.T,
) {
	config := emptyInfrastructureConfig()

	config.TrustProfiles =
		map[string]infrastructureTrustProfile{
			"system": {
				Mode:         infrastructureTrustPrivate,
				CABundleFile: "/example/ca.pem",
			},
		}

	if _, err := findInfrastructureTrustProfile(
		config, "system",
	); err == nil {
		t.Fatal("built-in system profile override accepted")
	}
}
