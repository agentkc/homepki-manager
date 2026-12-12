package main

import (
	"context"
	"errors"
	"os"
	"testing"

	"homepki.invalid/manager/dns/secureconfig"
)

const infrastructureFixturePath = "/example/homepki/config.json"

func TestInfrastructureLoaderOptionalMissing(
	t *testing.T,
) {
	config, err := resolveInfrastructureConfig(
		context.Background(),
		infrastructureFixturePath,
		true,
		func(context.Context, string, int64) ([]byte, error) {
			return nil, os.ErrNotExist
		},
	)

	if err != nil ||
		config.SchemaVersion != 1 ||
		config.Targets == nil ||
		len(config.Targets) != 0 {
		t.Fatal("missing optional file must yield empty inventory")
	}
}

func TestInfrastructureLoaderRequiredMissing(
	t *testing.T,
) {
	_, err := resolveInfrastructureConfig(
		context.Background(),
		infrastructureFixturePath,
		false,
		func(context.Context, string, int64) ([]byte, error) {
			return nil, os.ErrNotExist
		},
	)

	if !errors.Is(err, errInfrastructureConfigFile) {
		t.Fatal("missing required file accepted")
	}
}

func TestInfrastructureLoaderValidConfig(t *testing.T) {
	called := false

	config, err := resolveInfrastructureConfig(
		context.Background(),
		infrastructureFixturePath,
		false,
		func(
			_ context.Context,
			path string,
			limit int64,
		) ([]byte, error) {
			called = true

			if path != infrastructureFixturePath ||
				limit != infrastructureConfigMaxBytes {
				t.Fatal("incorrect reader arguments")
			}

			return []byte(
				infrastructureTestDocument(validStrictTarget),
			), nil
		},
	)

	if !called || err != nil ||
		len(config.Targets) != 1 {
		t.Fatal("valid configuration rejected")
	}
}

func TestInfrastructureLoaderUnsafeFile(t *testing.T) {
	for _, optional := range []bool{true, false} {
		_, err := resolveInfrastructureConfig(
			context.Background(),
			infrastructureFixturePath,
			optional,
			func(context.Context, string, int64) ([]byte, error) {
				return nil, secureconfig.ErrUnsafe
			},
		)

		if !errors.Is(err, errInfrastructureConfigFile) {
			t.Fatal("unsafe file accepted")
		}
	}
}

func TestInfrastructureLoaderInvalidJSON(t *testing.T) {
	for _, optional := range []bool{true, false} {
		_, err := resolveInfrastructureConfig(
			context.Background(),
			infrastructureFixturePath,
			optional,
			func(context.Context, string, int64) ([]byte, error) {
				return []byte(`{"schema_version":99}`), nil
			},
		)

		if !errors.Is(err, errInfrastructureConfigFile) {
			t.Fatal("invalid configuration accepted")
		}
	}
}

func TestInfrastructureLoaderInvalidPaths(t *testing.T) {
	paths := []string{
		"",
		"/",
		"config.json",
		"/example/../config.json",
		"/example//config.json",
		"/example/config.json\x00",
	}

	for _, path := range paths {
		_, err := resolveInfrastructureConfig(
			context.Background(),
			path,
			true,
			func(context.Context, string, int64) ([]byte, error) {
				t.Fatal("reader invoked for invalid path")
				return nil, nil
			},
		)

		if !errors.Is(err, errInfrastructureConfigFile) {
			t.Fatal("invalid path accepted")
		}
	}
}

func TestInfrastructureLoaderCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := resolveInfrastructureConfig(
		ctx,
		infrastructureFixturePath,
		true,
		func(context.Context, string, int64) ([]byte, error) {
			t.Fatal("reader invoked after cancellation")
			return nil, nil
		},
	)

	if !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation not respected")
	}
}

func TestInfrastructureLoaderCancellationDuringRead(
	t *testing.T,
) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	config, err := resolveInfrastructureConfig(
		ctx,
		infrastructureFixturePath,
		true,
		func(context.Context, string, int64) ([]byte, error) {
			cancel()
			return []byte(
				infrastructureTestDocument(validStrictTarget),
			), nil
		},
	)

	if !errors.Is(err, context.Canceled) ||
		len(config.Targets) != 0 {
		t.Fatal("configuration returned after cancellation")
	}
}

func TestInfrastructureLoaderSanitizedErrors(t *testing.T) {
	_, err := resolveInfrastructureConfig(
		context.Background(),
		infrastructureFixturePath,
		true,
		func(context.Context, string, int64) ([]byte, error) {
			return nil, errors.New("sensitive fixture detail")
		},
	)

	if err != errInfrastructureConfigFile {
		t.Fatal("reader error was not sanitized")
	}
}

func TestInfrastructureLoaderNilReader(t *testing.T) {
	_, err := resolveInfrastructureConfig(
		context.Background(),
		infrastructureFixturePath,
		true,
		nil,
	)

	if !errors.Is(err, errInfrastructureConfigFile) {
		t.Fatal("nil reader accepted")
	}
}
