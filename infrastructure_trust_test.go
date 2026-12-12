package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"
)

func infrastructureTrustFixture(
	t *testing.T,
	isCA bool,
) ([]byte, *x509.Certificate) {
	t.Helper()

	key, err := ecdsa.GenerateKey(
		elliptic.P256(),
		rand.Reader,
	)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "Example Test CA",
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}

	if isCA {
		template.KeyUsage |= x509.KeyUsageCertSign
	}

	der, err := x509.CreateCertificate(
		rand.Reader,
		template,
		template,
		&key.PublicKey,
		key,
	)

	if err != nil {
		t.Fatal(err)
	}

	cert, err := x509.ParseCertificate(der)

	if err != nil {
		t.Fatal(err)
	}

	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: der,
	}), cert
}

func TestInfrastructureTrustValidCA(t *testing.T) {
	data, _ := infrastructureTrustFixture(t, true)

	certs, err := parseInfrastructureCAs(data)

	if err != nil || len(certs) != 1 {
		t.Fatal("valid CA rejected")
	}
}

func TestInfrastructureTrustRejectsLeaf(t *testing.T) {
	data, _ := infrastructureTrustFixture(t, false)

	if _, err := parseInfrastructureCAs(data); err == nil {
		t.Fatal("non-CA certificate accepted")
	}
}

func TestInfrastructureTrustMalformedBundles(t *testing.T) {
	valid, _ := infrastructureTrustFixture(t, true)

	cases := [][]byte{
		nil,
		[]byte("invalid certificate"),
		[]byte("-----BEGIN PRIVATE KEY-----"),
		append([]byte("unexpected content\n"), valid...),
		append(append([]byte{}, valid...), []byte("garbage")...),
		make([]byte, infrastructureTrustMaxBytes+1),
	}

	for index, data := range cases {
		if _, err := parseInfrastructureCAs(data); err == nil {
			t.Fatalf("malformed bundle %d accepted", index)
		}
	}
}

func TestInfrastructureTrustSystemMode(t *testing.T) {
	system := x509.NewCertPool()

	roots, err := resolveInfrastructureTrust(
		context.Background(),
		infrastructureTrustProfile{
			Mode: infrastructureTrustSystem,
		},
		func() (*x509.CertPool, error) {
			return system, nil
		},
		func(context.Context, string, int64) ([]byte, error) {
			t.Fatal("system mode attempted private file read")
			return nil, nil
		},
	)

	if err != nil || roots == nil ||
		roots == system || !roots.Equal(system) {
		t.Fatal("system trust pool incorrect")
	}
}

func TestInfrastructureTrustPrivateMode(t *testing.T) {
	data, cert := infrastructureTrustFixture(t, true)

	expected := x509.NewCertPool()
	expected.AddCert(cert)

	roots, err := resolveInfrastructureTrust(
		context.Background(),
		infrastructureTrustProfile{
			Mode:         infrastructureTrustPrivate,
			CABundleFile: "/example/private-ca.pem",
		},
		func() (*x509.CertPool, error) {
			t.Fatal("private mode requested system roots")
			return nil, nil
		},
		func(
			_ context.Context,
			path string,
			limit int64,
		) ([]byte, error) {
			if path != "/example/private-ca.pem" ||
				limit != infrastructureTrustMaxBytes {
				t.Fatal("incorrect CA reader arguments")
			}

			return append([]byte(nil), data...), nil
		},
	)

	if err != nil || roots == nil ||
		!roots.Equal(expected) {
		t.Fatal("private trust pool incorrect")
	}
}

func TestInfrastructureTrustCombinedMode(t *testing.T) {
	_, systemCA := infrastructureTrustFixture(t, true)
	privateData, privateCA := infrastructureTrustFixture(t, true)

	system := x509.NewCertPool()
	system.AddCert(systemCA)

	before := system.Clone()
	expected := system.Clone()
	expected.AddCert(privateCA)

	roots, err := resolveInfrastructureTrust(
		context.Background(),
		infrastructureTrustProfile{
			Mode:         infrastructureTrustCombined,
			CABundleFile: "/example/private-ca.pem",
		},
		func() (*x509.CertPool, error) {
			return system, nil
		},
		func(context.Context, string, int64) ([]byte, error) {
			return append([]byte(nil), privateData...), nil
		},
	)

	if err != nil || roots == nil ||
		!roots.Equal(expected) {
		t.Fatal("combined trust pool incorrect")
	}

	if !system.Equal(before) {
		t.Fatal("original system pool modified")
	}
}

func TestInfrastructureTrustNoFallback(t *testing.T) {
	for _, mode := range []string{
		infrastructureTrustPrivate,
		infrastructureTrustCombined,
	} {
		roots, err := resolveInfrastructureTrust(
			context.Background(),
			infrastructureTrustProfile{
				Mode:         mode,
				CABundleFile: "/example/private-ca.pem",
			},
			func() (*x509.CertPool, error) {
				return x509.NewCertPool(), nil
			},
			func(context.Context, string, int64) ([]byte, error) {
				return nil, errors.New("fixture read failure")
			},
		)

		if err != errInfrastructureTrust || roots != nil {
			t.Fatal("failed private trust fell back to another pool")
		}
	}
}

func TestInfrastructureTrustInvalidProfiles(t *testing.T) {
	cases := []infrastructureTrustProfile{
		{},
		{Mode: "unknown"},
		{Mode: "SYSTEM"},
		{Mode: "system", CABundleFile: "/example/ca.pem"},
		{Mode: "private"},
		{Mode: "private", CABundleFile: "relative.pem"},
		{Mode: "combined", CABundleFile: "/example/../ca.pem"},
	}

	for index, profile := range cases {
		roots, err := resolveInfrastructureTrust(
			context.Background(),
			profile,
			func() (*x509.CertPool, error) {
				t.Fatal("invalid profile requested system roots")
				return nil, nil
			},
			func(context.Context, string, int64) ([]byte, error) {
				t.Fatal("invalid profile accessed filesystem")
				return nil, nil
			},
		)

		if err == nil || roots != nil {
			t.Fatalf("invalid profile %d accepted", index)
		}
	}
}

func TestInfrastructureTrustSystemFailure(t *testing.T) {
	roots, err := resolveInfrastructureTrust(
		context.Background(),
		infrastructureTrustProfile{
			Mode: infrastructureTrustSystem,
		},
		func() (*x509.CertPool, error) {
			return nil, errors.New("fixture system failure")
		},
		nil,
	)

	if err != errInfrastructureTrust || roots != nil {
		t.Fatal("system trust failure ignored")
	}
}

func TestInfrastructureTrustCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	roots, err := resolveInfrastructureTrust(
		ctx,
		infrastructureTrustProfile{
			Mode: infrastructureTrustSystem,
		},
		func() (*x509.CertPool, error) {
			t.Fatal("trust loaded after cancellation")
			return nil, nil
		},
		nil,
	)

	if !errors.Is(err, context.Canceled) || roots != nil {
		t.Fatal("trust cancellation ignored")
	}
}
