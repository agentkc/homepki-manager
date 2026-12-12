package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func infrastructureSSHFixture() infrastructureSSHProfile {
	return infrastructureSSHProfile{
		Host:           "gateway.example.net",
		Port:           2222,
		Username:       "homepki-manager",
		IdentityFile:   "/example/credentials/gateway.key",
		KnownHostsFile: "/example/trust/known_hosts",
	}
}

func infrastructureSSHDocument(profiles string) []byte {
	return []byte(
		`{"schema_version":1,"targets":[],` +
			`"ssh_profiles":` + profiles + `}`,
	)
}

func TestInfrastructureSSHProfilesValid(t *testing.T) {
	fixture := infrastructureSSHFixture()

	profiles := map[string]infrastructureSSHProfile{
		"gateway": fixture,
	}

	data, err := json.Marshal(profiles)
	if err != nil {
		t.Fatal(err)
	}

	config, err := decodeInfrastructureConfig(
		infrastructureSSHDocument(string(data)),
	)

	if err != nil || len(config.SSHProfiles) != 1 {
		t.Fatal("valid SSH profile rejected")
	}

	profile, err := findInfrastructureSSHProfile(
		config, "gateway",
	)

	if err != nil || profile != fixture {
		t.Fatal("SSH profile resolution failed")
	}
}

func TestInfrastructureSSHProfilesNoDefault(t *testing.T) {
	config, err := decodeInfrastructureConfig(
		[]byte(`{"schema_version":1,"targets":[]}`),
	)

	if err != nil || len(config.SSHProfiles) != 0 {
		t.Fatal("unexpected default SSH profile")
	}

	for _, id := range []string{
		"", "default", "gateway", "unknown",
	} {
		if _, err := findInfrastructureSSHProfile(
			config, id,
		); err == nil {
			t.Fatal("unknown SSH profile accepted")
		}
	}
}

func TestInfrastructureSSHProfilesEmpty(t *testing.T) {
	config, err := decodeInfrastructureConfig(
		infrastructureSSHDocument(`{}`),
	)

	if err != nil || len(config.SSHProfiles) != 0 {
		t.Fatal("empty SSH configuration rejected")
	}
}

func TestInfrastructureSSHProfileInvalidValues(t *testing.T) {
	cases := []infrastructureSSHProfile{}

	for _, host := range []string{
		"",
		"-gateway",
		"root@gateway.example.net",
		"ssh://gateway.example.net",
		"gateway.example.net;command",
	} {
		p := infrastructureSSHFixture()
		p.Host = host
		cases = append(cases, p)
	}

	for _, port := range []int{-1, 0, 65536} {
		p := infrastructureSSHFixture()
		p.Port = port
		cases = append(cases, p)
	}

	for _, username := range []string{
		"", "-root", "root@example.net",
		"user name", "user;command",
	} {
		p := infrastructureSSHFixture()
		p.Username = username
		cases = append(cases, p)
	}

	for _, path := range []string{
		"",
		"relative.key",
		"/",
		"/example/../key",
		"/example//key",
		"/example/key%h",
		"/example/key with spaces",
		"/example/key;command",
		"/example/key*",
		"/example/key\x00",
	} {
		p := infrastructureSSHFixture()
		p.IdentityFile = path
		cases = append(cases, p)

		p = infrastructureSSHFixture()
		p.KnownHostsFile = path
		cases = append(cases, p)
	}

	p := infrastructureSSHFixture()
	p.KnownHostsFile = p.IdentityFile
	cases = append(cases, p)

	for index, profile := range cases {
		if validateInfrastructureSSHProfile(
			profile,
		) == nil {
			t.Fatalf("invalid SSH profile %d accepted", index)
		}
	}
}

func TestInfrastructureSSHProfilesStrictJSON(t *testing.T) {
	raw, err := json.Marshal(infrastructureSSHFixture())
	if err != nil {
		t.Fatal(err)
	}

	valid := string(raw)

	cases := []string{
		`null`,
		`[]`,
		`true`,
		`{"gateway":null}`,
		`{"Invalid":` + valid + `}`,
		`{"gateway":` + valid + `,"gateway":` + valid + `}`,
		`{"gateway":` + valid + `,"gatewa\u0079":` + valid + `}`,
	}

	for _, altered := range []string{
		strings.Replace(valid, `"host":`, `"Host":`, 1),
		strings.Replace(valid, `"port":2222`, `"port":null`, 1),
		strings.Replace(valid, `"port":2222`, `"port":"2222"`, 1),
		strings.Replace(valid, `"port":2222`, `"port":22,"port":2222`, 1),
		strings.Replace(valid, `"port":2222,`, ``, 1),
		strings.TrimSuffix(valid, "}") + `,"password":"fixture"}`,
		strings.TrimSuffix(valid, "}") + `,"private_key":"fixture"}`,
		strings.TrimSuffix(valid, "}") + `,"ssh_options":[]}`,
		strings.TrimSuffix(valid, "}") + `,"remote_command":"fixture"}`,
	} {
		cases = append(cases, `{"gateway":`+altered+`}`)
	}

	for index, profiles := range cases {
		if _, err := decodeInfrastructureConfig(
			infrastructureSSHDocument(profiles),
		); err == nil {
			t.Fatalf("invalid SSH JSON case %d accepted", index)
		}
	}
}

func TestInfrastructureSSHProfilesMaximum(t *testing.T) {
	profiles := make(map[string]infrastructureSSHProfile)

	for i := 0; i < infrastructureMaxSSHProfiles+1; i++ {
		profiles[fmt.Sprintf("profile-%d", i)] =
			infrastructureSSHFixture()
	}

	raw, err := json.Marshal(profiles)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := decodeInfrastructureConfig(
		infrastructureSSHDocument(string(raw)),
	); err == nil {
		t.Fatal("excessive SSH profile count accepted")
	}
}

func TestInfrastructureSSHProfilesNoPrivilegeGrant(t *testing.T) {
	config := emptyInfrastructureConfig()

	config.SSHProfiles =
		map[string]infrastructureSSHProfile{
			"gateway": infrastructureSSHFixture(),
		}

	config.Targets = append(
		config.Targets,
		infrastructureInventoryFixture(),
	)

	targets, err := infrastructureCertificateTargets(config)

	if err != nil || len(targets) != 1 {
		t.Fatal("inventory conversion failed")
	}

	if targets[0].Provider != "inventory" ||
		len(targets[0].Capabilities) != 1 ||
		targets[0].Capabilities[0] != "inspect" {
		t.Fatal("SSH profile granted privileged capability")
	}
}

func TestInfrastructureSSHProfilesTypedValidation(t *testing.T) {
	config := emptyInfrastructureConfig()

	profile := infrastructureSSHFixture()
	profile.Port = 0

	config.SSHProfiles =
		map[string]infrastructureSSHProfile{
			"gateway": profile,
		}

	if _, err := findInfrastructureSSHProfile(
		config, "gateway",
	); err == nil {
		t.Fatal("invalid typed SSH profile accepted")
	}
}
