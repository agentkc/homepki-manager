package main

import (
	"context"
	"crypto/x509"
)

type infrastructureTrustLoader func(
	context.Context,
	infrastructureTrustProfile,
) (*x509.CertPool, error)

type infrastructureLoadedTrust struct {
	profile infrastructureTrustProfile
	roots   *x509.CertPool
}

// prepareInfrastructureInspectionTrust loads the trust
// pools required by enabled inspection targets.
//
// Trust pools are immutable after preparation.
// No partially prepared inventory is returned on failure.
func prepareInfrastructureInspectionTrust(
	ctx context.Context,
	targets []certificateTarget,
	loader infrastructureTrustLoader,
) ([]certificateTarget, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	prepared := make(
		[]certificateTarget,
		len(targets),
	)

	cache := make(
		map[string]infrastructureLoadedTrust,
	)

	for index, target := range targets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if loader == nil ||
			target.Provider != "inventory" ||
			len(target.Capabilities) != 1 ||
			target.Capabilities[0] != "inspect" ||
			target.Fleet ||
			target.InspectionRoots != nil ||
			!infrastructureIDPattern.MatchString(
				target.InspectionTrustID,
			) {
			return nil, errInfrastructureTrust
		}

		if err := validateInfrastructureTrustProfile(
			target.InspectionTrust,
		); err != nil {
			return nil, errInfrastructureTrust
		}

		if target.InspectionTrustID == "system" &&
			target.InspectionTrust.Mode != infrastructureTrustSystem {
			return nil, errInfrastructureTrust
		}

		loaded, found := cache[target.InspectionTrustID]

		if found {
			if loaded.profile != target.InspectionTrust {
				return nil, errInfrastructureTrust
			}
		} else {
			roots, err := loader(
				ctx,
				target.InspectionTrust,
			)

			if canceled := ctx.Err(); canceled != nil {
				return nil, canceled
			}

			if err != nil || roots == nil {
				return nil, errInfrastructureTrust
			}

			loaded = infrastructureLoadedTrust{
				profile: target.InspectionTrust,
				roots:   roots.Clone(),
			}

			cache[target.InspectionTrustID] = loaded
		}

		target.InspectionRoots = loaded.roots

		prepared[index] = target
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return prepared, nil
}

// certificateInspectionRoots keeps configured inventory
// trust separate from existing privileged provider trust.
func certificateInspectionRoots(
	target certificateTarget,
) (*x509.CertPool, error) {
	if target.Provider == "inventory" ||
		target.InspectionTrustID != "" {

		if target.Provider != "inventory" ||
			target.InspectionTrustID == "" ||
			target.InspectionRoots == nil {
			return nil, errInfrastructureTrust
		}

		return target.InspectionRoots, nil
	}

	// Existing provider trust is deliberately unchanged.
	return nil, errInfrastructureTrust
}
