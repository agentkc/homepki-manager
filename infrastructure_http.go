package main

import "net/http"

// registerInfrastructureRoutes exposes only the initial
// inspection API. Privileged providers remain disconnected.
func (a *app) registerInfrastructureRoutes(
	mux *http.ServeMux,
) {
	mux.HandleFunc("/api/session", a.session)
	mux.HandleFunc("/api/certificates", a.certificates)

	reject := func(w http.ResponseWriter, r *http.Request) {
		reply(w, http.StatusNotFound, map[string]any{
			"ok":    false,
			"error": "API endpoint unavailable",
		})
	}

	mux.HandleFunc("/api", reject)
	mux.HandleFunc("/api/", reject)
}
