package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func infrastructureTargetTrustConfig() infrastructureConfig {
	config := emptyInfrastructureConfig()

	config.TrustProfiles =
		map[string]infrastructureTrustProfile{
			"internal": {
				Mode:         infrastructureTrustPrivate,
				CABundleFile: "/example/internal-ca.pem",
			},
			"hybrid": {
				Mode:         infrastructureTrustCombined,
				CABundleFile: "/example/hybrid-ca.pem",
			},
		}

	return config
}

func TestInfrastructureTargetTrustDefault(t *testing.T) {
	config := infrastructureTargetTrustConfig()

	config.Targets = append(
		config.Targets,
		infrastructureInventoryFixture(),
	)

	targets, err := infrastructureCertificateTargets(config)

	if err != nil || len(targets) != 1 {
		t.Fatal("target conversion failed")
	}

	if targets[0].InspectionTrustID != "system" ||
		targets[0].InspectionTrust.Mode != infrastructureTrustSystem ||
		targets[0].InspectionTrust.CABundleFile != "" {
		t.Fatal("incorrect default trust assignment")
	}
}

func TestInfrastructureTargetTrustNamed(t *testing.T) {
	config := infrastructureTargetTrustConfig()

	fixture := infrastructureInventoryFixture()
	fixture.TrustProfile = "internal"

	config.Targets = append(config.Targets, fixture)

	targets, err := infrastructureCertificateTargets(config)

	if err != nil || len(targets) != 1 {
		t.Fatal("named trust assignment failed")
	}

	target := targets[0]

	if target.InspectionTrustID != "internal" ||
		target.InspectionTrust.Mode != infrastructureTrustPrivate ||
		target.InspectionTrust.CABundleFile != "/example/internal-ca.pem" {
		t.Fatal("incorrect named trust assignment")
	}
}

func TestInfrastructureTargetTrustExplicitSystem(t *testing.T) {
	config := infrastructureTargetTrustConfig()

	fixture := infrastructureInventoryFixture()
	fixture.TrustProfile = "system"

	config.Targets = append(config.Targets, fixture)

	targets, err := infrastructureCertificateTargets(config)

	if err != nil || len(targets) != 1 ||
		targets[0].InspectionTrustID != "system" ||
		targets[0].InspectionTrust.Mode != infrastructureTrustSystem {
		t.Fatal("explicit system profile rejected")
	}
}

func TestInfrastructureTargetTrustUnknown(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		config := infrastructureTargetTrustConfig()

		fixture := infrastructureInventoryFixture()
		fixture.TrustProfile = "unknown"
		fixture.Enabled = enabled

		config.Targets = append(config.Targets, fixture)

		targets, err := infrastructureCertificateTargets(config)

		if err == nil || targets != nil {
			t.Fatal("unknown trust profile accepted")
		}
	}
}

func TestInfrastructureTargetTrustStrictJSON(t *testing.T) {
	fields := []string{
		`"trust_profile":""`,
		`"trust_profile":null`,
		`"trust_profile":true`,
		`"trust_profile":123`,
		`"trust_profile":[]`,
		`"trust_profile":{}`,
		`"trust_profile":"SYSTEM"`,
		`"trust_profile":"unknown"`,
		`"Trust_Profile":"system"`,
		`"trust_profile":"system","trust_profile":"system"`,
		`"trust_profile":"system","trust_profil\u0065":"system"`,
	}

	for index, field := range fields {
		target := strings.Replace(
			validStrictTarget,
			`"enabled":false`,
			`"enabled":false,`+field,
			1,
		)

		input := infrastructureTestDocument(target)

		if _, err := decodeInfrastructureConfig(
			[]byte(input),
		); err == nil {
			t.Fatalf("invalid trust field %d accepted", index)
		}
	}
}

func TestInfrastructureTargetTrustProfileIsolation(t *testing.T) {
	config := infrastructureTargetTrustConfig()

	first := infrastructureInventoryFixture()
	first.TrustProfile = "internal"

	second := infrastructureInventoryFixture()
	second.ID = "gateway-02"
	second.TrustProfile = "hybrid"

	third := infrastructureInventoryFixture()
	third.ID = "gateway-03"
	third.TrustProfile = "system"

	config.Targets = append(
		config.Targets,
		first,
		second,
		third,
	)

	targets, err := infrastructureCertificateTargets(config)

	if err != nil || len(targets) != 3 {
		t.Fatal("target conversion failed")
	}

	if targets[0].InspectionTrust.Mode != infrastructureTrustPrivate ||
		targets[1].InspectionTrust.Mode != infrastructureTrustCombined ||
		targets[2].InspectionTrust.Mode != infrastructureTrustSystem {
		t.Fatal("device trust profiles were mixed")
	}

	targets[0].InspectionTrust.CABundleFile = "modified"

	if targets[1].InspectionTrust.CABundleFile != "/example/hybrid-ca.pem" ||
		config.TrustProfiles["internal"].CABundleFile != "/example/internal-ca.pem" {
		t.Fatal("trust metadata is not independent")
	}
}

func TestInfrastructureTargetTrustRoundTrip(t *testing.T) {
	config := infrastructureTargetTrustConfig()

	fixture := infrastructureInventoryFixture()
	fixture.TrustProfile = "internal"

	config.Targets = append(config.Targets, fixture)

	data, err := json.Marshal(config)

	if err != nil {
		t.Fatal(err)
	}

	decoded, err := decodeInfrastructureConfig(data)

	if err != nil || len(decoded.Targets) != 1 {
		t.Fatal("configuration round trip failed")
	}

	if decoded.Targets[0].TrustProfile != "internal" {
		t.Fatal("trust profile lost during round trip")
	}
}

func TestInfrastructureTargetTrustNoPrivilegeEscalation(t *testing.T) {
	config := infrastructureTargetTrustConfig()

	fixture := infrastructureInventoryFixture()
	fixture.ID = "udr7"
	fixture.TrustProfile = "internal"

	config.Targets = append(config.Targets, fixture)

	targets, err := infrastructureCertificateTargets(config)

	if err != nil || len(targets) != 1 {
		t.Fatal("target conversion failed")
	}

	target := targets[0]

	if target.Provider != "inventory" ||
		len(target.Capabilities) != 1 ||
		target.Capabilities[0] != "inspect" ||
		target.Fleet {
		t.Fatal("trust profile introduced privileged capabilities")
	}
}
