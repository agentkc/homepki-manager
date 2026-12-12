package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"

	"homepki.invalid/manager/dns/secureconfig"
)

const (
	infrastructureTrustSystem   = "system"
	infrastructureTrustPrivate  = "private"
	infrastructureTrustCombined = "combined"
	infrastructureTrustMaxBytes = 512 * 1024
)

var errInfrastructureTrust = errors.New(
	"infrastructure trust configuration rejected",
)

type infrastructureTrustProfile struct {
	Mode         string `json:"mode"`
	CABundleFile string `json:"ca_bundle_file"`
}

type infrastructureSystemRoots func() (*x509.CertPool, error)

// parseInfrastructureCAs accepts only explicit PEM CA
// certificates. It does not accept private keys,
// leaf certificates or unrelated PEM objects.
func parseInfrastructureCAs(
	data []byte,
) ([]*x509.Certificate, error) {
	if len(data) == 0 ||
		len(data) > infrastructureTrustMaxBytes {
		return nil, errInfrastructureTrust
	}

	begin := []byte("-----BEGIN CERTIFICATE-----")
	end := []byte("-----END CERTIFICATE-----")

	certificates := make([]*x509.Certificate, 0)

	for {
		data = bytes.TrimSpace(data)

		if len(data) == 0 {
			break
		}

		if !bytes.HasPrefix(data, begin) {
			return nil, errInfrastructureTrust
		}

		endIndex := bytes.Index(data, end)

		if endIndex < 0 {
			return nil, errInfrastructureTrust
		}

		endIndex += len(end)

		encoded := data[:endIndex]
		data = data[endIndex:]

		block, remainder := pem.Decode(encoded)

		if block == nil ||
			block.Type != "CERTIFICATE" ||
			len(block.Headers) != 0 ||
			len(bytes.TrimSpace(remainder)) != 0 ||
			bytes.Count(encoded, begin) != 1 {
			return nil, errInfrastructureTrust
		}

		cert, err := x509.ParseCertificate(block.Bytes)

		if err != nil ||
			!cert.BasicConstraintsValid ||
			!cert.IsCA ||
			(cert.KeyUsage != 0 &&
				cert.KeyUsage&x509.KeyUsageCertSign == 0) {
			return nil, errInfrastructureTrust
		}

		certificates = append(certificates, cert)

		if len(certificates) > 256 {
			return nil, errInfrastructureTrust
		}
	}

	if len(certificates) == 0 {
		return nil, errInfrastructureTrust
	}

	return certificates, nil
}

func resolveInfrastructureTrust(
	ctx context.Context,
	profile infrastructureTrustProfile,
	systemRoots infrastructureSystemRoots,
	reader infrastructureConfigReader,
) (roots *x509.CertPool, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	defer func() {
		if canceled := ctx.Err(); canceled != nil {
			roots = nil
			err = canceled
		}
	}()

	switch profile.Mode {
	case infrastructureTrustSystem:
		if profile.CABundleFile != "" {
			return nil, errInfrastructureTrust
		}

	case infrastructureTrustPrivate,
		infrastructureTrustCombined:

		if reader == nil ||
			!validInfrastructureConfigPath(
				profile.CABundleFile,
			) {
			return nil, errInfrastructureTrust
		}

	default:
		return nil, errInfrastructureTrust
	}

	if profile.Mode == infrastructureTrustPrivate {
		roots = x509.NewCertPool()
	} else {
		if systemRoots == nil {
			return nil, errInfrastructureTrust
		}

		system, err := systemRoots()

		if err != nil || system == nil {
			return nil, errInfrastructureTrust
		}

		// Never mutate the supplied system trust pool.
		roots = system.Clone()
	}

	if profile.Mode == infrastructureTrustSystem {
		return roots, nil
	}

	data, err := reader(
		ctx,
		profile.CABundleFile,
		infrastructureTrustMaxBytes,
	)

	defer clear(data)

	if err != nil {
		return nil, errInfrastructureTrust
	}

	certificates, err := parseInfrastructureCAs(data)

	if err != nil {
		return nil, errInfrastructureTrust
	}

	for _, cert := range certificates {
		roots.AddCert(cert)
	}

	return roots, nil
}

func loadInfrastructureTrust(
	ctx context.Context,
	profile infrastructureTrustProfile,
) (*x509.CertPool, error) {
	return resolveInfrastructureTrust(
		ctx,
		profile,
		x509.SystemCertPool,
		secureconfig.Read,
	)
}
