package main

import (
	"strings"
	"testing"
)

func TestInfrastructureEmptyInventory(t *testing.T) {
	config, err := decodeInfrastructureConfig(
		[]byte(`{"schema_version":1,"targets":[]}`),
	)

	if err != nil || len(config.Targets) != 0 {
		t.Fatal("empty inventory must be accepted")
	}
}

func TestInfrastructureValidTarget(t *testing.T) {
	config, err := decodeInfrastructureConfig([]byte(`{
		"schema_version": 1,
		"targets": [{
			"id": "gateway-01",
			"name": "Gateway",
			"enabled": true,
			"hostname": "gateway.example.net",
			"port": 443,
			"provider": "inventory",
			"renew_before_hours": 720
		}]
	}`))

	if err != nil || len(config.Targets) != 1 {
		t.Fatal("valid target rejected")
	}

	if !config.Targets[0].Enabled {
		t.Fatal("enabled state not preserved")
	}
}

func TestInfrastructureInvalidConfig(t *testing.T) {
	cases := []string{
		``,
		`null`,
		`{}`,
		`{"schema_version":2,"targets":[]}`,
		`{"schema_version":1,"targets":null}`,
		`{"schema_version":1,"targets":[],"unknown":true}`,
		`{"schema_version":1,"targets":[]} {}`,
		strings.Repeat("x", infrastructureConfigMaxBytes+1),
	}

	for index, input := range cases {
		if _, err := decodeInfrastructureConfig(
			[]byte(input),
		); err == nil {
			t.Fatalf("invalid case %d accepted", index)
		}
	}
}

func TestInfrastructureDuplicateTargets(t *testing.T) {
	target := `{
		"id":"gateway",
		"name":"Gateway",
		"hostname":"gateway.example.net",
		"port":443,
		"provider":"inventory",
		"renew_before_hours":720
	}`

	input := `{"schema_version":1,"targets":[` +
		target + "," + target + `]}`

	if _, err := decodeInfrastructureConfig(
		[]byte(input),
	); err == nil {
		t.Fatal("duplicate target accepted")
	}
}

func TestInfrastructureHostnameValidation(t *testing.T) {
	valid := []string{
		"gateway.example.net",
		"localhost",
		"192.0.2.10",
		"2001:db8::10",
	}

	invalid := []string{
		"",
		"https://gateway.example.net",
		"gateway.example.net:443",
		"-gateway.example.net",
		"gateway..example.net",
		"gateway/example",
		"gateway;command",
	}

	for _, host := range valid {
		if !validInfrastructureHostname(host) {
			t.Fatalf("valid hostname rejected: %s", host)
		}
	}

	for _, host := range invalid {
		if validInfrastructureHostname(host) {
			t.Fatalf("invalid hostname accepted: %s", host)
		}
	}
}

func TestInfrastructurePrivilegedProviderRejected(t *testing.T) {
	input := `{
		"schema_version":1,
		"targets":[{
			"id":"gateway",
			"name":"Gateway",
			"hostname":"gateway.example.net",
			"port":443,
			"provider":"udr7-stepca-bridge",
			"renew_before_hours":720
		}]
	}`

	if _, err := decodeInfrastructureConfig(
		[]byte(input),
	); err == nil {
		t.Fatal("unenrolled privileged provider accepted")
	}
}
