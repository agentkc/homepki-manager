package main

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"
)

func infrastructureInspectionFixture(
	t *testing.T,
	profiles ...string,
) []certificateTarget {
	t.Helper()

	config := infrastructureTargetTrustConfig()

	for index, profile := range profiles {
		target := infrastructureInventoryFixture()

		target.ID = string(rune('a' + index))
		target.TrustProfile = profile

		config.Targets = append(
			config.Targets,
			target,
		)
	}

	targets, err := infrastructureCertificateTargets(config)

	if err != nil {
		t.Fatal("fixture conversion failed")
	}

	return targets
}

func TestInfrastructureInspectionTrustEmpty(t *testing.T) {
	targets, err := prepareInfrastructureInspectionTrust(
		context.Background(),
		[]certificateTarget{},
		func(
			context.Context,
			infrastructureTrustProfile,
		) (*x509.CertPool, error) {
			t.Fatal("empty inventory attempted trust loading")
			return nil, nil
		},
	)

	if err != nil ||
		targets == nil ||
		len(targets) != 0 {
		t.Fatal("empty inventory rejected")
	}
}

func TestInfrastructureInspectionTrustPrepared(t *testing.T) {
	targets := infrastructureInspectionFixture(
		t, "internal",
	)

	pool := x509.NewCertPool()

	_, cert := infrastructureTrustFixture(t, true)
	pool.AddCert(cert)

	prepared, err := prepareInfrastructureInspectionTrust(
		context.Background(),
		targets,
		func(
			_ context.Context,
			profile infrastructureTrustProfile,
		) (*x509.CertPool, error) {
			if profile.Mode != infrastructureTrustPrivate {
				t.Fatal("incorrect trust mode selected")
			}

			return pool, nil
		},
	)

	if err != nil || len(prepared) != 1 {
		t.Fatal("trust preparation failed")
	}

	roots, err := certificateInspectionRoots(prepared[0])

	if err != nil ||
		roots == nil ||
		roots == pool ||
		!roots.Equal(pool) {
		t.Fatal("prepared trust pool incorrect")
	}

	if targets[0].InspectionRoots != nil {
		t.Fatal("original target modified")
	}
}

func TestInfrastructureInspectionTrustCache(t *testing.T) {
	targets := infrastructureInspectionFixture(
		t, "internal", "internal", "system",
	)

	calls := 0

	prepared, err := prepareInfrastructureInspectionTrust(
		context.Background(),
		targets,
		func(
			context.Context,
			infrastructureTrustProfile,
		) (*x509.CertPool, error) {
			calls++
			return x509.NewCertPool(), nil
		},
	)

	if err != nil || len(prepared) != 3 || calls != 2 {
		t.Fatal("trust profile caching failed")
	}

	if prepared[0].InspectionRoots !=
		prepared[1].InspectionRoots {
		t.Fatal("identical profiles were not reused")
	}

	if prepared[0].InspectionRoots ==
		prepared[2].InspectionRoots {
		t.Fatal("different profiles share a trust pool")
	}
}

func TestInfrastructureInspectionTrustNoPartialResult(
	t *testing.T,
) {
	targets := infrastructureInspectionFixture(
		t, "system", "internal",
	)

	prepared, err := prepareInfrastructureInspectionTrust(
		context.Background(),
		targets,
		func(
			_ context.Context,
			profile infrastructureTrustProfile,
		) (*x509.CertPool, error) {
			if profile.Mode == infrastructureTrustPrivate {
				return nil, errors.New("private fixture failure")
			}

			return x509.NewCertPool(), nil
		},
	)

	if err != errInfrastructureTrust ||
		prepared != nil {
		t.Fatal("failed trust returned partial inventory")
	}

	for _, target := range targets {
		if target.InspectionRoots != nil {
			t.Fatal("failed preparation modified input")
		}
	}
}

func TestInfrastructureInspectionTrustMissingPool(
	t *testing.T,
) {
	targets := infrastructureInspectionFixture(
		t, "system",
	)

	roots, err := certificateInspectionRoots(targets[0])

	if err == nil || roots != nil {
		t.Fatal("unprepared inspection trust accepted")
	}
}

func TestInfrastructureInspectionTrustRejectsConflict(
	t *testing.T,
) {
	targets := infrastructureInspectionFixture(
		t, "internal", "internal",
	)

	targets[1].InspectionTrust.CABundleFile =
		"/example/different-ca.pem"

	prepared, err := prepareInfrastructureInspectionTrust(
		context.Background(),
		targets,
		func(
			context.Context,
			infrastructureTrustProfile,
		) (*x509.CertPool, error) {
			return x509.NewCertPool(), nil
		},
	)

	if err == nil || prepared != nil {
		t.Fatal("conflicting trust profile accepted")
	}
}

func TestInfrastructureInspectionTrustRejectsPrivilege(
	t *testing.T,
) {
	targets := infrastructureInspectionFixture(
		t, "internal",
	)

	targets[0].Provider = "udr7-stepca-bridge"

	prepared, err := prepareInfrastructureInspectionTrust(
		context.Background(),
		targets,
		func(
			context.Context,
			infrastructureTrustProfile,
		) (*x509.CertPool, error) {
			t.Fatal("privileged provider entered inspection loader")
			return nil, nil
		},
	)

	if err == nil || prepared != nil {
		t.Fatal("privileged inspection enrollment accepted")
	}

	if roots, err := certificateInspectionRoots(
		targets[0],
	); err == nil || roots != nil {
		t.Fatal("privileged provider accepted inventory trust")
	}
}

func TestInfrastructureInspectionTrustCancellation(
	t *testing.T,
) {
	targets := infrastructureInspectionFixture(
		t, "system",
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	prepared, err := prepareInfrastructureInspectionTrust(
		ctx,
		targets,
		func(
			context.Context,
			infrastructureTrustProfile,
		) (*x509.CertPool, error) {
			cancel()
			return x509.NewCertPool(), nil
		},
	)

	if !errors.Is(err, context.Canceled) ||
		prepared != nil {
		t.Fatal("cancelled preparation accepted")
	}
}

func TestInfrastructureInspectionTrustNilPool(t *testing.T) {
	targets := infrastructureInspectionFixture(
		t, "system",
	)

	prepared, err := prepareInfrastructureInspectionTrust(
		context.Background(),
		targets,
		func(
			context.Context,
			infrastructureTrustProfile,
		) (*x509.CertPool, error) {
			return nil, nil
		},
	)

	if err == nil || prepared != nil {
		t.Fatal("nil trust pool accepted")
	}
}
