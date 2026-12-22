package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

type PeerManager interface {
	Create(context.Context, string, string, time.Time) (Provisioning, error)
	Delete(context.Context, string) error
}

type API struct {
	manager PeerManager
	token   string
}

func NewAPI(manager PeerManager, token string) (*API, error) {
	if manager == nil || len(token) < 32 {
		return nil, errors.New("gateway manager and a 32-character control token are required")
	}
	return &API{manager: manager, token: token}, nil
}

func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	mux.Handle("POST /v1/peers", a.authorize(http.HandlerFunc(a.createPeer)))
	mux.Handle("DELETE /v1/peers/{deviceID}", a.authorize(http.HandlerFunc(a.deletePeer)))
	return securityHeaders(mux)
}

func (a *API) authorize(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		token := strings.TrimPrefix(header, "Bearer ")
		if header == token || !ConstantTimeTokenEqual(a.token, token) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *API) createPeer(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()

	var body struct {
		DeviceID  string `json:"device_id"`
		PublicKey string `json:"public_key"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := decoder.Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	expiresAt, err := time.Parse(time.RFC3339, body.ExpiresAt)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	result, err := a.manager.Create(ctx, body.DeviceID, body.PublicKey, expiresAt)
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidPeerRequest):
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid peer request"})
		case errors.Is(err, ErrPeerConflict):
			writeJSON(w, http.StatusConflict, map[string]string{"error": "peer conflict"})
		default:
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "peer provisioning failed"})
		}
		return
	}
	writeJSON(w, http.StatusCreated, result)
}

func (a *API) deletePeer(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	if err := a.manager.Delete(ctx, r.PathValue("deviceID")); err != nil {
		switch {
		case errors.Is(err, ErrInvalidPeerRequest):
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid device identifier"})
		case errors.Is(err, ErrPeerNotFound):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "peer not found"})
		default:
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "peer removal failed"})
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}
