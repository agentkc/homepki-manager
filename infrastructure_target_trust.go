package main

// resolveInfrastructureTargetTrust resolves a device's
// selected trust profile without reading any CA files.
//
// Only an omitted profile selects the built-in default.
// Unknown named profiles never fall back to system trust.
func resolveInfrastructureTargetTrust(
	config infrastructureConfig,
	target infrastructureTarget,
) (string, infrastructureTrustProfile, error) {
	id := target.TrustProfile

	if id == "" {
		id = "system"
	}

	profile, err := findInfrastructureTrustProfile(
		config,
		id,
	)

	if err != nil {
		return "", infrastructureTrustProfile{},
			errInfrastructureConfig
	}

	return id, profile, nil
}
