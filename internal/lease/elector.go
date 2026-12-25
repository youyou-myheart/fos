package lease

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/youyou-myheart/fos/pkg/storage"
)

const leasePrefix = "fos/leases/"

// Record is the strongly consistent lease state persisted in FMeta KV.
type Record struct {
	Name          string `json:"name"`
	HolderID      string `json:"holder_id"`
	FencingToken  uint64 `json:"fencing_token"`
	ExpiresAtUnix int64  `json:"expires_at_unix_ms"`
	UpdatedAtUnix int64  `json:"updated_at_unix_ms"`
}

func (r Record) IsExpired(now time.Time) bool {
	return now.UnixMilli() >= r.ExpiresAtUnix
}

// Elector provides strongly consistent Active-Standby leader election and
// per-bucket work leases using storage.KVStore atomic CAS (PutIfAbsent / CompareAndSwap).
type Elector struct {
	kv storage.KVStore
}

func NewElector(kv storage.KVStore) *Elector {
	return &Elector{kv: kv}
}

// Acquire attempts to acquire or renew a named lease for holderID with duration ttl.
// Returns (record, acquired, error). When another live holder owns the lease, acquired is false
// and the current owner's Record is returned.
func (e *Elector) Acquire(ctx context.Context, name, holderID string, ttl time.Duration) (Record, bool, error) {
	if name == "" || holderID == "" {
		return Record{}, false, errors.New("lease name and holder_id required")
	}
	if ttl <= 0 {
		ttl = 10 * time.Second
	}
	key := leasePrefix + name
	now := time.Now().UTC()

	for attempt := 0; attempt < 4; attempt++ {
		raw, ok, err := e.kv.Get(ctx, key)
		if err != nil {
			return Record{}, false, err
		}
		if !ok {
			rec := Record{
				Name:          name,
				HolderID:      holderID,
				FencingToken:  1,
				ExpiresAtUnix: now.Add(ttl).UnixMilli(),
				UpdatedAtUnix: now.UnixMilli(),
			}
			enc, _ := json.Marshal(rec)
			err = e.kv.PutIfAbsent(ctx, key, enc)
			if err == nil {
				return rec, true, nil
			}
			if errors.Is(err, storage.ErrConflict) {
				continue
			}
			return Record{}, false, err
		}

		var cur Record
		if err := json.Unmarshal(raw, &cur); err != nil {
			return Record{}, false, err
		}
		if cur.HolderID != holderID && !cur.IsExpired(now) {
			return cur, false, nil
		}
		nextToken := cur.FencingToken
		if cur.HolderID != holderID {
			nextToken++ // Monotonic fencing token bumps on leadership transfer.
		}
		next := Record{
			Name:          name,
			HolderID:      holderID,
			FencingToken:  nextToken,
			ExpiresAtUnix: now.Add(ttl).UnixMilli(),
			UpdatedAtUnix: now.UnixMilli(),
		}
		enc, _ := json.Marshal(next)
		err = e.kv.CompareAndSwap(ctx, key, raw, enc)
		if err == nil {
			return next, true, nil
		}
		if errors.Is(err, storage.ErrConflict) {
			continue
		}
		return Record{}, false, err
	}
	return Record{}, false, storage.ErrConflict
}

// Release voluntarily gives up a lease currently held by holderID.
func (e *Elector) Release(ctx context.Context, name, holderID string) (bool, error) {
	key := leasePrefix + name
	raw, ok, err := e.kv.Get(ctx, key)
	if err != nil || !ok {
		return false, err
	}
	var cur Record
	if err := json.Unmarshal(raw, &cur); err != nil {
		return false, err
	}
	if cur.HolderID != holderID {
		return false, nil
	}
	if err := e.kv.Delete(ctx, key); err != nil {
		return false, err
	}
	return true, nil
}

// Current inspects the current lease record (if any).
func (e *Elector) Current(ctx context.Context, name string) (Record, bool, error) {
	raw, ok, err := e.kv.Get(ctx, leasePrefix+name)
	if err != nil || !ok {
		return Record{}, ok, err
	}
	var cur Record
	if err := json.Unmarshal(raw, &cur); err != nil {
		return Record{}, false, err
	}
	return cur, true, nil
}

// MetaClient allows stateless background services (fos-gc, fos-rebalancer, fos-replicator)
// to coordinate leader election through fos-meta's /v1/leases API.
type MetaClient struct {
	metaURL string
	client  *http.Client
}

func NewMetaClient(metaURL string, client *http.Client) *MetaClient {
	return &MetaClient{metaURL: strings.TrimRight(metaURL, "/"), client: client}
}

func (c *MetaClient) Acquire(ctx context.Context, name, holderID string, ttl time.Duration) (Record, bool, error) {
	body, _ := json.Marshal(map[string]any{
		"name":      name,
		"holder_id": holderID,
		"ttl_ms":    ttl.Milliseconds(),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.metaURL+"/v1/leases/acquire", bytes.NewReader(body))
	if err != nil {
		return Record{}, false, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return Record{}, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return Record{}, false, fmt.Errorf("lease acquire returned %d", resp.StatusCode)
	}
	var out struct {
		Acquired bool   `json:"acquired"`
		Lease    Record `json:"lease"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return Record{}, false, err
	}
	return out.Lease, out.Acquired, nil
}

func (c *MetaClient) Release(ctx context.Context, name, holderID string) error {
	body, _ := json.Marshal(map[string]any{
		"name":      name,
		"holder_id": holderID,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.metaURL+"/v1/leases/release", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func (c *MetaClient) Current(ctx context.Context, name string) (Record, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.metaURL+"/v1/leases/"+url.PathEscape(name), nil)
	if err != nil {
		return Record{}, false, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return Record{}, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return Record{}, false, nil
	}
	if resp.StatusCode >= 300 {
		return Record{}, false, fmt.Errorf("lease current returned %d", resp.StatusCode)
	}
	var rec Record
	if err := json.NewDecoder(resp.Body).Decode(&rec); err != nil {
		return Record{}, false, err
	}
	return rec, true, nil
}
