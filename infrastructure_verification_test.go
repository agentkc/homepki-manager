package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

type infrastructureVerificationIdentity struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func infrastructureIssueCertificate(
	t *testing.T,
	template *x509.Certificate,
	parent *infrastructureVerificationIdentity,
) infrastructureVerificationIdentity {
	t.Helper()

	key, err := ecdsa.GenerateKey(
		elliptic.P256(),
		rand.Reader,
	)
	if err != nil {
		t.Fatal(err)
	}

	parentCert := template
	parentKey := key

	if parent != nil {
		parentCert = parent.cert
		parentKey = parent.key
	}

	der, err := x509.CreateCertificate(
		rand.Reader,
		template,
		parentCert,
		&key.PublicKey,
		parentKey,
	)
	if err != nil {
		t.Fatal(err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	return infrastructureVerificationIdentity{
		cert: cert,
		key:  key,
	}
}

type infrastructureVerificationPKI struct {
	root         infrastructureVerificationIdentity
	intermediate infrastructureVerificationIdentity
}

func infrastructureCreateTestPKI(
	t *testing.T,
	name string,
) infrastructureVerificationPKI {
	t.Helper()

	now := time.Now()

	root := infrastructureIssueCertificate(
		t,
		&x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject: pkix.Name{
				CommonName: name + " Root",
			},
			NotBefore:             now.Add(-365 * 24 * time.Hour),
			NotAfter:              now.Add(365 * 24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign |
				x509.KeyUsageCRLSign,
		},
		nil,
	)

	intermediate := infrastructureIssueCertificate(
		t,
		&x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject: pkix.Name{
				CommonName: name + " Intermediate",
			},
			NotBefore:             now.Add(-180 * 24 * time.Hour),
			NotAfter:              now.Add(180 * 24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign |
				x509.KeyUsageCRLSign,
			MaxPathLen:     0,
			MaxPathLenZero: true,
		},
		&root,
	)

	return infrastructureVerificationPKI{
		root:         root,
		intermediate: intermediate,
	}
}

func infrastructureCreateServerCertificate(
	t *testing.T,
	pki infrastructureVerificationPKI,
	notBefore time.Time,
	notAfter time.Time,
	usage x509.ExtKeyUsage,
) infrastructureVerificationIdentity {
	t.Helper()

	return infrastructureIssueCertificate(
		t,
		&x509.Certificate{
			SerialNumber: big.NewInt(3),
			Subject: pkix.Name{
				CommonName: "gateway.example.net",
			},
			DNSNames: []string{
				"gateway.example.net",
			},
			IPAddresses: []net.IP{
				net.ParseIP("127.0.0.1"),
			},
			NotBefore:             notBefore,
			NotAfter:              notAfter,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{
				usage,
			},
		},
		&pki.intermediate,
	)
}

// Prepare two independent trust profiles through the
// actual inventory adapter and configurable trust engine.
// Only filesystem reads are replaced with test fixtures.
func infrastructureVerificationTargets(
	t *testing.T,
	a infrastructureVerificationPKI,
	b infrastructureVerificationPKI,
) []certificateTarget {
	t.Helper()

	config := emptyInfrastructureConfig()

	config.TrustProfiles =
		map[string]infrastructureTrustProfile{
			"authority-a": {
				Mode:         infrastructureTrustPrivate,
				CABundleFile: "/example/authority-a.pem",
			},
			"authority-b": {
				Mode:         infrastructureTrustPrivate,
				CABundleFile: "/example/authority-b.pem",
			},
		}

	first := infrastructureInventoryFixture()
	first.ID = "gateway-a"
	first.TrustProfile = "authority-a"

	second := infrastructureInventoryFixture()
	second.ID = "gateway-b"
	second.TrustProfile = "authority-b"

	config.Targets = append(
		config.Targets,
		first,
		second,
	)

	targets, err := infrastructureCertificateTargets(config)
	if err != nil {
		t.Fatal(err)
	}

	prepared, err := prepareInfrastructureInspectionTrust(
		context.Background(),
		targets,
		func(
			ctx context.Context,
			profile infrastructureTrustProfile,
		) (*x509.CertPool, error) {
			return resolveInfrastructureTrust(
				ctx,
				profile,
				func() (*x509.CertPool, error) {
					t.Fatal("private profile accessed system trust")
					return nil, nil
				},
				func(
					_ context.Context,
					path string,
					_ int64,
				) ([]byte, error) {
					var cert *x509.Certificate

					switch path {
					case "/example/authority-a.pem":
						cert = a.root.cert
					case "/example/authority-b.pem":
						cert = b.root.cert
					default:
						t.Fatal("unexpected CA bundle")
					}

					return pem.EncodeToMemory(
						&pem.Block{
							Type:  "CERTIFICATE",
							Bytes: cert.Raw,
						},
					), nil
				},
			)
		},
	)

	if err != nil || len(prepared) != 2 {
		t.Fatal("test trust preparation failed")
	}

	return prepared
}

func TestInfrastructureVerificationMatrix(t *testing.T) {
	a := infrastructureCreateTestPKI(t, "Authority A")
	b := infrastructureCreateTestPKI(t, "Authority B")
	c := infrastructureCreateTestPKI(t, "Unknown Authority")

	targets := infrastructureVerificationTargets(t, a, b)

	now := time.Now()

	valid := infrastructureCreateServerCertificate(
		t, a,
		now.Add(-time.Hour),
		now.Add(48*time.Hour),
		x509.ExtKeyUsageServerAuth,
	)

	expired := infrastructureCreateServerCertificate(
		t, a,
		now.Add(-48*time.Hour),
		now.Add(-time.Hour),
		x509.ExtKeyUsageServerAuth,
	)

	future := infrastructureCreateServerCertificate(
		t, a,
		now.Add(24*time.Hour),
		now.Add(48*time.Hour),
		x509.ExtKeyUsageServerAuth,
	)

	wrongUsage := infrastructureCreateServerCertificate(
		t, a,
		now.Add(-time.Hour),
		now.Add(48*time.Hour),
		x509.ExtKeyUsageClientAuth,
	)

	unknown := infrastructureCreateServerCertificate(
		t, c,
		now.Add(-time.Hour),
		now.Add(48*time.Hour),
		x509.ExtKeyUsageServerAuth,
	)

	validB := infrastructureCreateServerCertificate(
		t, b,
		now.Add(-time.Hour),
		now.Add(48*time.Hour),
		x509.ExtKeyUsageServerAuth,
	)

	chain := func(
		leaf infrastructureVerificationIdentity,
		pki infrastructureVerificationPKI,
	) []*x509.Certificate {
		return []*x509.Certificate{
			leaf.cert,
			pki.intermediate.cert,
		}
	}

	wrongHost := targets[0]
	wrongHost.Hostname = "wrong.example.net"

	missingRoots := targets[0]
	missingRoots.InspectionRoots = nil

	cases := []struct {
		name      string
		target    certificateTarget
		peer      []*x509.Certificate
		wantChain bool
		wantHost  bool
	}{
		{
			"trusted-authority-a",
			targets[0], chain(valid, a), true, true,
		},
		{
			"trusted-authority-b",
			targets[1], chain(validB, b), true, true,
		},
		{
			"incorrect-hostname",
			wrongHost, chain(valid, a), true, false,
		},
		{
			"unknown-authority",
			targets[0], chain(unknown, c), false, true,
		},
		{
			"missing-intermediate",
			targets[0],
			[]*x509.Certificate{valid.cert},
			false, true,
		},
		{
			"expired-certificate",
			targets[0], chain(expired, a), false, true,
		},
		{
			"not-yet-valid",
			targets[0], chain(future, a), false, true,
		},
		{
			"incorrect-key-usage",
			targets[0], chain(wrongUsage, a), false, true,
		},
		{
			"cross-profile-a-to-b",
			targets[1], chain(valid, a), false, true,
		},
		{
			"cross-profile-b-to-a",
			targets[0], chain(validB, b), false, true,
		},
		{
			"missing-trust-pool",
			missingRoots, chain(valid, a), false, true,
		},
		{
			"no-peer-certificate",
			targets[0], nil, false, false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			chainValid, hostnameValid, detail :=
				verifyPresentedCertificate(
					tc.target,
					tls.ConnectionState{
						PeerCertificates: tc.peer,
					},
				)

			if chainValid != tc.wantChain ||
				hostnameValid != tc.wantHost {
				t.Fatalf(
					"chain=%t hostname=%t detail=%q",
					chainValid,
					hostnameValid,
					detail,
				)
			}

			trusted := chainValid && hostnameValid

			if trusted && detail != "" {
				t.Fatal("trusted certificate reported error")
			}

			if !trusted && detail == "" {
				t.Fatal("untrusted certificate lacked error")
			}
		})
	}
}

func TestInfrastructureVerificationLoopbackTLS(t *testing.T) {
	a := infrastructureCreateTestPKI(t, "Authority A")
	b := infrastructureCreateTestPKI(t, "Authority B")

	targets := infrastructureVerificationTargets(t, a, b)

	now := time.Now()

	leaf := infrastructureCreateServerCertificate(
		t, a,
		now.Add(-time.Hour),
		now.Add(48*time.Hour),
		x509.ExtKeyUsageServerAuth,
	)

	// Explicit IPv4 loopback listener only.
	listener, err := net.Listen(
		"tcp4",
		"127.0.0.1:0",
	)
	if err != nil {
		t.Fatal(err)
	}

	server := &httptest.Server{
		Listener: listener,
		Config: &http.Server{
			Handler: http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					t.Error("inspection sent an HTTP request")
					w.WriteHeader(http.StatusNoContent)
				},
			),
		},
		TLS: &tls.Config{
			MinVersion: tls.VersionTLS12,
			Certificates: []tls.Certificate{
				{
					Certificate: [][]byte{
						leaf.cert.Raw,
						a.intermediate.cert.Raw,
					},
					PrivateKey: leaf.key,
				},
			},
		},
	}

	server.StartTLS()
	defer server.Close()

	host, portText, err := net.SplitHostPort(
		listener.Addr().String(),
	)
	if err != nil {
		t.Fatal(err)
	}

	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}

	for index, target := range targets {
		target.Hostname = host
		target.Port = port

		ctx, cancel := context.WithTimeout(
			context.Background(),
			5*time.Second,
		)

		result := inspectCertificate(ctx, target)
		cancel()

		wantTrusted := index == 0

		if result.Trusted != wantTrusted {
			t.Fatalf(
				"profile %d trusted=%t error=%s verification=%s",
				index,
				result.Trusted,
				result.Error,
				result.VerificationError,
			)
		}

		if !result.HostnameValid ||
			result.Subject != leaf.cert.Subject.CommonName ||
			len(result.FingerprintSHA256) != 64 ||
			result.SerialNumber != "3" {
			t.Fatal("incorrect inspected certificate metadata")
		}

		if result.ChainValid != wantTrusted {
			t.Fatal("incorrect chain validation")
		}

		if !wantTrusted && result.VerificationError == "" {
			t.Fatal("wrong profile lacked verification error")
		}
	}
}
