package main

import (
	"testing"
	"time"
)

func infrastructureInventoryFixture() infrastructureTarget {
	return infrastructureTarget{
		ID:               "gateway-01",
		Name:             "Example Gateway",
		Enabled:          true,
		Hostname:         "gateway.example.net",
		Port:             443,
		Provider:         "inventory",
		RenewBeforeHours: 720,
	}
}

func TestInfrastructureInventoryEmpty(t *testing.T) {
	targets, err := infrastructureCertificateTargets(
		emptyInfrastructureConfig(),
	)

	if err != nil || targets == nil || len(targets) != 0 {
		t.Fatal("empty inventory rejected")
	}
}

func TestInfrastructureInventoryEnabledTarget(t *testing.T) {
	fixture := infrastructureInventoryFixture()

	config := emptyInfrastructureConfig()
	config.Targets = append(config.Targets, fixture)

	targets, err := infrastructureCertificateTargets(config)

	if err != nil || len(targets) != 1 {
		t.Fatal("enabled target rejected")
	}

	target := targets[0]

	if target.ID != fixture.ID ||
		target.Name != fixture.Name ||
		target.Hostname != fixture.Hostname ||
		target.Port != fixture.Port ||
		target.Provider != "inventory" ||
		target.RenewalThreshold != 720*time.Hour {
		t.Fatal("target conversion incorrect")
	}
}

func TestInfrastructureInventoryDisabledTarget(t *testing.T) {
	fixture := infrastructureInventoryFixture()
	fixture.Enabled = false

	config := emptyInfrastructureConfig()
	config.Targets = append(config.Targets, fixture)

	targets, err := infrastructureCertificateTargets(config)

	if err != nil || len(targets) != 0 {
		t.Fatal("disabled target entered runtime inventory")
	}
}

func TestInfrastructureInventoryCapabilities(t *testing.T) {
	config := emptyInfrastructureConfig()

	config.Targets = append(
		config.Targets,
		infrastructureInventoryFixture(),
	)

	targets, err := infrastructureCertificateTargets(config)

	if err != nil || len(targets) != 1 {
		t.Fatal("target conversion failed")
	}

	target := targets[0]

	if len(target.Capabilities) != 1 ||
		target.Capabilities[0] != "inspect" {
		t.Fatal("unexpected privileged capability")
	}

	if target.Fleet ||
		target.FleetHostname != "" ||
		target.FleetPort != 0 {
		t.Fatal("unexpected fleet enrollment")
	}
}

func TestInfrastructureInventoryRejectsInvalidTypedConfig(
	t *testing.T,
) {
	fixture := infrastructureInventoryFixture()
	fixture.Provider = "udr7-stepca-bridge"

	config := emptyInfrastructureConfig()
	config.Targets = append(config.Targets, fixture)

	targets, err := infrastructureCertificateTargets(config)

	if err == nil || targets != nil {
		t.Fatal("invalid typed configuration accepted")
	}
}

func TestInfrastructureInventoryMixedEnrollment(t *testing.T) {
	enabled := infrastructureInventoryFixture()

	disabled := infrastructureInventoryFixture()
	disabled.ID = "disabled-01"
	disabled.Enabled = false

	config := emptyInfrastructureConfig()
	config.Targets = append(
		config.Targets,
		enabled,
		disabled,
	)

	targets, err := infrastructureCertificateTargets(config)

	if err != nil ||
		len(targets) != 1 ||
		targets[0].ID != enabled.ID {
		t.Fatal("mixed enrollment conversion failed")
	}
}

func TestInfrastructureInventoryIndependentCapabilities(
	t *testing.T,
) {
	first := infrastructureInventoryFixture()

	second := infrastructureInventoryFixture()
	second.ID = "gateway-02"

	config := emptyInfrastructureConfig()
	config.Targets = append(config.Targets, first, second)

	targets, err := infrastructureCertificateTargets(config)

	if err != nil || len(targets) != 2 {
		t.Fatal("target conversion failed")
	}

	targets[0].Capabilities[0] = "modified"

	if targets[1].Capabilities[0] != "inspect" {
		t.Fatal("targets share mutable capability storage")
	}
}
