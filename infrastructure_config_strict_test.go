package main

import (
	"strings"
	"testing"
)

const validStrictTarget = `{
	"id":"gateway",
	"name":"Gateway",
	"enabled":false,
	"hostname":"gateway.example.net",
	"port":443,
	"provider":"inventory",
	"renew_before_hours":720
}`

func infrastructureTestDocument(target string) string {
	return `{"schema_version":1,"targets":[` +
		target + `]}`
}

func TestInfrastructureStrictValidDisabledTarget(t *testing.T) {
	config, err := decodeInfrastructureConfig(
		[]byte(infrastructureTestDocument(validStrictTarget)),
	)

	if err != nil || len(config.Targets) != 1 {
		t.Fatal("valid disabled target rejected")
	}

	if config.Targets[0].Enabled {
		t.Fatal("disabled target unexpectedly enabled")
	}
}

func TestInfrastructureStrictRootFields(t *testing.T) {
	cases := []string{
		`{"schema_version":1,"schema_version":1,"targets":[]}`,
		`{"schema_version":1,"targets":[],"targets":[]}`,
		`{"Schema_Version":1,"targets":[]}`,
		`{"schema_version":1,"Targets":[]}`,
		`{"schema_version":null,"targets":[]}`,
		`{"schema_version":1,"targets":null}`,
		`{"schema_version":1,"t\u0061rgets":[],"targets":[]}`,
	}

	for index, input := range cases {
		if _, err := decodeInfrastructureConfig(
			[]byte(input),
		); err == nil {
			t.Fatalf("invalid root case %d accepted", index)
		}
	}
}

func TestInfrastructureStrictTargetFields(t *testing.T) {
	cases := []string{
		strings.Replace(validStrictTarget,
			`"enabled":false`,
			`"enabled":false,"enabled":true`, 1),

		strings.Replace(validStrictTarget,
			`"enabled":false`,
			`"Enabled":true`, 1),

		strings.Replace(validStrictTarget,
			`"enabled":false,`, "", 1),

		strings.Replace(validStrictTarget,
			`"enabled":false`,
			`"enabled":null`, 1),

		strings.Replace(validStrictTarget,
			`"port":443`,
			`"port":443,"port":8443`, 1),

		strings.Replace(validStrictTarget,
			`"port":443`,
			`"port":"443"`, 1),

		strings.Replace(validStrictTarget,
			`"id":"gateway"`,
			`"id":"gateway","i\u0064":"other"`, 1),

		strings.Replace(validStrictTarget,
			`"name":"Gateway"`,
			`"name":null`, 1),

		strings.Replace(validStrictTarget,
			`"provider":"inventory"`,
			`"provider":"inventory","password":"fixture"`, 1),

		`null`,
		`[]`,
		`true`,
	}

	for index, target := range cases {
		input := infrastructureTestDocument(target)

		if _, err := decodeInfrastructureConfig(
			[]byte(input),
		); err == nil {
			t.Fatalf("invalid target case %d accepted", index)
		}
	}
}

func TestInfrastructureStrictInvalidUTF8(t *testing.T) {
	input := infrastructureTestDocument(
		strings.Replace(
			validStrictTarget,
			"Gateway",
			string([]byte{0xff}),
			1,
		),
	)

	if _, err := decodeInfrastructureConfig(
		[]byte(input),
	); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
}
