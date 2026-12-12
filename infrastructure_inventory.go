package main

import (
	"encoding/json"
	"time"
)

// infrastructureCertificateTargets converts validated
// configuration into inspection-only runtime targets.
//
// No privileged capabilities or production defaults
// may be introduced by this conversion.
func infrastructureCertificateTargets(
	config infrastructureConfig,
) ([]certificateTarget, error) {
	// Revalidate typed configuration so callers cannot
	// bypass the protected configuration schema.
	data, err := json.Marshal(config)
	if err != nil {
		return nil, errInfrastructureConfig
	}

	validated, err := decodeInfrastructureConfig(data)
	if err != nil {
		return nil, errInfrastructureConfig
	}

	targets := make(
		[]certificateTarget,
		0,
		len(validated.Targets),
	)

	for _, configured := range validated.Targets {
		if !configured.Enabled {
			continue
		}

		trustID, trustProfile, err :=
			resolveInfrastructureTargetTrust(
				validated, configured,
			)

		if err != nil {
			return nil, errInfrastructureConfig
		}

		targets = append(targets, certificateTarget{
			InspectionTrustID: trustID,
			InspectionTrust:   trustProfile,
			ID:                configured.ID,
			Name:              configured.Name,
			Hostname:          configured.Hostname,
			Port:              configured.Port,
			Provider:          "inventory",
			RenewalThreshold: time.Duration(
				configured.RenewBeforeHours,
			) * time.Hour,
			Capabilities: []string{"inspect"},
		})
	}

	return targets, nil
}
