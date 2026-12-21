package data

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/youyou-myheart/fos/internal/metrics"
	"github.com/youyou-myheart/fos/pkg/storage"
)

// Service implements the stateless fos-data microservice backed by FStore Blobs.
type Service struct {
	blobs   storage.BlobStore
	metrics *metrics.Registry
}

func New(blobs storage.BlobStore) *Service {
	return &Service{
		blobs:   blobs,
		metrics: metrics.New("fos-data"),
	}
}

func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"service":"fos-data"}` + "\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ready":true}` + "\n"))
	})
	mux.Handle("GET /metrics", s.metrics.Handler())

	mux.HandleFunc("PUT /v1/blobs", func(w http.ResponseWriter, r *http.Request) {
		info, err := s.blobs.PutBlob(r.Context(), r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		s.metrics.Counter("fos_data_blobs_written_total").Add(1)
		s.metrics.Counter("fos_data_bytes_written_total").Add(info.Size)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(info)
	})

	mux.HandleFunc("GET /v1/blobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		q := r.URL.Query()
		offset, _ := strconv.ParseInt(q.Get("offset"), 10, 64)
		length, err := strconv.ParseInt(q.Get("length"), 10, 64)
		if err != nil || q.Get("length") == "" {
			sz, serr := s.blobs.BlobSize(r.Context(), id)
			if errors.Is(serr, storage.ErrNotFound) {
				http.Error(w, "blob not found", http.StatusNotFound)
				return
			}
			if serr != nil {
				http.Error(w, serr.Error(), http.StatusInternalServerError)
				return
			}
			length = sz - offset
		}
		payload, err := s.blobs.ReadRange(r.Context(), id, offset, length)
		if errors.Is(err, storage.ErrNotFound) {
			http.Error(w, "blob not found", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		s.metrics.Counter("fos_data_blobs_read_total").Add(1)
		s.metrics.Counter("fos_data_bytes_read_total").Add(int64(len(payload)))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	})

	mux.HandleFunc("DELETE /v1/blobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := s.blobs.DeleteBlob(r.Context(), r.PathValue("id")); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		s.metrics.Counter("fos_data_blobs_deleted_total").Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}
