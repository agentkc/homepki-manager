package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestInfrastructureHTTPAllowedRoutes(t *testing.T) {
	a := &app{}
	mux := http.NewServeMux()

	a.registerInfrastructureRoutes(mux)

	for _, route := range []string{
		"/api/session",
		"/api/certificates",
	} {
		request := httptest.NewRequest(
			http.MethodGet, route, nil,
		)

		_, pattern := mux.Handler(request)

		if pattern != route {
			t.Fatalf("allowed route unavailable: %s", route)
		}
	}
}

func TestInfrastructureHTTPRejectsPrivilegedRoutes(
	t *testing.T,
) {
	a := &app{}
	mux := http.NewServeMux()

	a.registerInfrastructureRoutes(mux)

	// Model the frontend catch-all without starting Zoraxy.
	mux.HandleFunc("/", func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		t.Error("API request reached frontend fallback")
	})

	routes := []string{
		"/api/status",
		"/api/check?target=udr7",
		"/api/renew?target=udr7",
		"/api/deploy?target=udr7",
		"/api/export?target=udr7",
		"/api/export-ticket?target=udr7",
		"/api/download",
		"/api/fleet",
		"/api/renewal-audit",
		"/api/public-acme/preflight",
		"/api/dns/providers",
		"/api/dns/records",
		"/api/unknown",
		"/api",
		"/api/",
	}

	for _, route := range routes {
		for _, method := range []string{
			http.MethodGet,
			http.MethodPost,
			http.MethodPut,
			http.MethodDelete,
		} {
			request := httptest.NewRequest(
				method, route, nil,
			)

			// Verify routing before invoking any handler.
			_, pattern := mux.Handler(request)

			if pattern != "/api/" &&
				pattern != "/api" {
				t.Fatalf(
					"unexpected route registered: %s",
					route,
				)
			}

			response := httptest.NewRecorder()
			mux.ServeHTTP(response, request)

			if response.Code != http.StatusNotFound {
				t.Fatalf(
					"route %s %s returned %d",
					method, route, response.Code,
				)
			}

			if response.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("API rejection missing cache protection")
			}
		}
	}
}

func TestInfrastructureHTTPEmptyInventory(t *testing.T) {
	config, err := resolveInfrastructureConfig(
		context.Background(),
		infrastructureFixturePath,
		true,
		func(context.Context, string, int64) ([]byte, error) {
			return nil, os.ErrNotExist
		},
	)

	if err != nil {
		t.Fatal("missing configuration rejected")
	}

	targets, err := infrastructureCertificateTargets(config)

	if err != nil || len(targets) != 0 {
		t.Fatal("missing configuration populated inventory")
	}

	// Preserve the legacy regression test fixture.
	previous := certificateTargets
	certificateTargets = targets

	t.Cleanup(func() {
		certificateTargets = previous
	})

	a := &app{}
	mux := http.NewServeMux()

	a.registerInfrastructureRoutes(mux)

	request := httptest.NewRequest(
		http.MethodGet,
		"/api/certificates",
		nil,
	)

	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf(
			"empty inventory returned %d",
			response.Code,
		)
	}

	var payload struct {
		Certificates []certificateStatus `json:"certificates"`
	}

	if err := json.Unmarshal(
		response.Body.Bytes(),
		&payload,
	); err != nil {
		t.Fatal("invalid inventory response")
	}

	if payload.Certificates == nil ||
		len(payload.Certificates) != 0 {
		t.Fatal("expected explicit empty certificate inventory")
	}
}

func TestInfrastructureHTTPFrontendUnaffected(t *testing.T) {
	a := &app{}
	mux := http.NewServeMux()

	a.registerInfrastructureRoutes(mux)

	mux.HandleFunc("/", func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		w.WriteHeader(http.StatusOK)
	})

	request := httptest.NewRequest(
		http.MethodGet, "/", nil,
	)

	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatal("frontend route unavailable")
	}
}
