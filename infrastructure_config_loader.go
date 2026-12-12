package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"homepki.invalid/manager/dns/secureconfig"
)

const defaultInfrastructureConfigPath = "/etc/homepki-manager/config.json"

var errInfrastructureConfigFile = errors.New(
	"infrastructure configuration file rejected",
)

type infrastructureConfigReader func(
	context.Context,
	string,
	int64,
) ([]byte, error)

func emptyInfrastructureConfig() infrastructureConfig {
	return infrastructureConfig{
		SchemaVersion: infrastructureSchemaVersion,
		Targets:       []infrastructureTarget{},
	}
}

func validInfrastructureConfigPath(path string) bool {
	return path != "" &&
		path != "/" &&
		filepath.IsAbs(path) &&
		filepath.Clean(path) == path &&
		!strings.ContainsRune(path, 0)
}

func resolveInfrastructureConfig(
	ctx context.Context,
	path string,
	optional bool,
	reader infrastructureConfigReader,
) (config infrastructureConfig, err error) {
	if err := ctx.Err(); err != nil {
		return infrastructureConfig{}, err
	}

	defer func() {
		if canceled := ctx.Err(); canceled != nil {
			config = infrastructureConfig{}
			err = canceled
		}
	}()

	if reader == nil ||
		!validInfrastructureConfigPath(path) {
		return infrastructureConfig{},
			errInfrastructureConfigFile
	}

	data, readErr := reader(
		ctx,
		path,
		int64(infrastructureConfigMaxBytes),
	)

	defer clear(data)

	if readErr != nil {
		if optional &&
			errors.Is(readErr, os.ErrNotExist) {
			return emptyInfrastructureConfig(), nil
		}

		return infrastructureConfig{},
			errInfrastructureConfigFile
	}

	config, err = decodeInfrastructureConfig(data)

	if err != nil {
		return infrastructureConfig{},
			errInfrastructureConfigFile
	}

	return config, nil
}

func loadInfrastructureConfig(
	ctx context.Context,
	path string,
	optional bool,
) (infrastructureConfig, error) {
	return resolveInfrastructureConfig(
		ctx,
		path,
		optional,
		secureconfig.Read,
	)
}
