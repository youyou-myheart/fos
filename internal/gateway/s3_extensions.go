package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/youyou-myheart/fos/internal/meta"
)

func (s *Service) fetchObjectMetaVersion(ctx context.Context, bucket, key, versionID string) (meta.ObjectMeta, int) {
	if versionID == "" {
		return s.fetchObjectMeta(ctx, bucket, key)
	}
	u := fmt.Sprintf("%s/v1/version-object/%s/%s?versionId=%s", s.metaURL, url.PathEscape(bucket), key, url.QueryEscape(versionID))
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	resp, err := s.client.Do(req)
	if err != nil {
		return meta.ObjectMeta{}, http.StatusBadGateway
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return meta.ObjectMeta{}, resp.StatusCode
	}
	var obj meta.ObjectMeta
	if err := json.NewDecoder(resp.Body).Decode(&obj); err != nil {
		return meta.ObjectMeta{}, http.StatusBadGateway
	}
	return obj, http.StatusOK
}

func (s *Service) streamBlobRange(ctx context.Context, dst io.Writer, poolID, blobID string, offset, length int64) error {
	u := fmt.Sprintf("%s/v1/blobs/%s?offset=%d&length=%d", s.dataURL, url.PathEscape(blobID), offset, length)
	if poolID != "" {
		u += "&pool=" + url.QueryEscape(poolID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Fos-Priority", "p0")
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fos-data stream read failed: %d", resp.StatusCode)
	}
	_, err = io.Copy(dst, resp.Body)
	return err
}

func (s *Service) handlePutBucketVersioning(w http.ResponseWriter, r *http.Request, bucket string) {
	var xmlReq struct {
		Status string `xml:"Status"`
	}
	if err := xml.NewDecoder(r.Body).Decode(&xmlReq); err != nil {
		writeS3Error(w, http.StatusBadRequest, "MalformedXML", err.Error())
		return
	}
	payload, _ := json.Marshal(map[string]string{"status": xmlReq.Status})
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodPut, s.metaURL+"/v1/buckets/"+url.PathEscape(bucket)+"/versioning", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		writeS3Error(w, http.StatusNotFound, "NoSuchBucket", "Bucket does not exist")
		return
	}
	if resp.StatusCode >= 300 {
		writeS3Error(w, resp.StatusCode, "InvalidArgument", "invalid versioning status")
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Service) handleGetBucketVersioning(w http.ResponseWriter, r *http.Request, bucket string) {
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, s.metaURL+"/v1/buckets/"+url.PathEscape(bucket), nil)
	resp, err := s.client.Do(req)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		writeS3Error(w, http.StatusNotFound, "NoSuchBucket", "Bucket does not exist")
		return
	}
	var b meta.Bucket
	_ = json.NewDecoder(resp.Body).Decode(&b)
	type verCfg struct {
		XMLName xml.Name `xml:"VersioningConfiguration"`
		Xmlns   string   `xml:"xmlns,attr"`
		Status  string   `xml:"Status,omitempty"`
	}
	writeXML(w, http.StatusOK, verCfg{Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/", Status: b.Versioning})
}

func (s *Service) handleListObjectVersions(w http.ResponseWriter, r *http.Request, bucket string) {
	q := r.URL.Query()
	u := fmt.Sprintf("%s/v1/versions/%s?prefix=%s&max-keys=%s",
		s.metaURL, url.PathEscape(bucket), url.QueryEscape(q.Get("prefix")), url.QueryEscape(q.Get("max-keys")))
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, u, nil)
	resp, err := s.client.Do(req)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		writeS3Error(w, http.StatusNotFound, "NoSuchBucket", "Bucket does not exist")
		return
	}
	var payload struct {
		Versions []meta.ObjectMeta `json:"versions"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&payload)
	type xmlVer struct {
		Key          string `xml:"Key"`
		VersionId    string `xml:"VersionId"`
		LastModified string `xml:"LastModified"`
		ETag         string `xml:"ETag,omitempty"`
		Size         int64  `xml:"Size,omitempty"`
		StorageClass string `xml:"StorageClass,omitempty"`
	}
	type xmlDM struct {
		Key          string `xml:"Key"`
		VersionId    string `xml:"VersionId"`
		LastModified string `xml:"LastModified"`
	}
	type listVersionsResult struct {
		XMLName       xml.Name `xml:"ListVersionsResult"`
		Xmlns         string   `xml:"xmlns,attr"`
		Name          string   `xml:"Name"`
		Versions      []xmlVer `xml:"Version"`
		DeleteMarkers []xmlDM  `xml:"DeleteMarker"`
	}
	out := listVersionsResult{Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/", Name: bucket}
	for _, v := range payload.Versions {
		if v.IsDeleteMarker {
			out.DeleteMarkers = append(out.DeleteMarkers, xmlDM{Key: v.Key, VersionId: v.VersionID, LastModified: v.LastModified})
		} else {
			out.Versions = append(out.Versions, xmlVer{
				Key: v.Key, VersionId: v.VersionID, LastModified: v.LastModified,
				ETag: `"` + v.ETag + `"`, Size: v.Size, StorageClass: v.StorageClass,
			})
		}
	}
	writeXML(w, http.StatusOK, out)
}

func (s *Service) handleBatchDelete(w http.ResponseWriter, r *http.Request, bucket string) {
	var xmlReq struct {
		Objects []struct {
			Key       string `xml:"Key"`
			VersionId string `xml:"VersionId"`
		} `xml:"Object"`
	}
	if err := xml.NewDecoder(r.Body).Decode(&xmlReq); err != nil {
		writeS3Error(w, http.StatusBadRequest, "MalformedXML", err.Error())
		return
	}
	var mreq meta.BatchDeleteRequest
	mreq.Bucket = bucket
	for _, o := range xmlReq.Objects {
		mreq.Items = append(mreq.Items, struct {
			Key       string `json:"key"`
			VersionID string `json:"version_id,omitempty"`
		}{Key: o.Key, VersionID: o.VersionId})
	}
	raw, _ := json.Marshal(mreq)
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, s.metaURL+"/v1/objects/batch-delete", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	defer resp.Body.Close()
	var mres meta.BatchDeleteResult
	_ = json.NewDecoder(resp.Body).Decode(&mres)
	type xmlDeleted struct {
		Key       string `xml:"Key"`
		VersionId string `xml:"VersionId,omitempty"`
	}
	type deleteResult struct {
		XMLName xml.Name     `xml:"DeleteResult"`
		Xmlns   string       `xml:"xmlns,attr"`
		Deleted []xmlDeleted `xml:"Deleted"`
	}
	out := deleteResult{Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/"}
	for _, d := range mres.Deleted {
		out.Deleted = append(out.Deleted, xmlDeleted{Key: d.Key, VersionId: d.VersionID})
	}
	writeXML(w, http.StatusOK, out)
}

func (s *Service) handlePutBucketLifecycle(w http.ResponseWriter, r *http.Request, bucket string) {
	var xmlReq struct {
		Rules []struct {
			ID         string `xml:"ID"`
			Prefix     string `xml:"Filter>Prefix"`
			Status     string `xml:"Status"`
			Expiration struct {
				Days int `xml:"Days"`
			} `xml:"Expiration"`
			Transition struct {
				Days         int    `xml:"Days"`
				StorageClass string `xml:"StorageClass"`
			} `xml:"Transition"`
			AbortMPU struct {
				Days int `xml:"DaysAfterInitiation"`
			} `xml:"AbortIncompleteMultipartUpload"`
		} `xml:"Rule"`
	}
	if err := xml.NewDecoder(r.Body).Decode(&xmlReq); err != nil {
		writeS3Error(w, http.StatusBadRequest, "MalformedXML", err.Error())
		return
	}
	cfg := meta.LifecycleConfig{Bucket: bucket}
	for _, rl := range xmlReq.Rules {
		cfg.Rules = append(cfg.Rules, meta.LifecycleRule{
			ID:                     rl.ID,
			Prefix:                 rl.Prefix,
			Enabled:                rl.Status == "" || rl.Status == "Enabled",
			ExpireDays:             rl.Expiration.Days,
			TransitionDays:         rl.Transition.Days,
			TransitionStorageClass: rl.Transition.StorageClass,
			AbortIncompleteMPUDays: rl.AbortMPU.Days,
		})
	}
	raw, _ := json.Marshal(cfg)
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodPut, s.metaURL+"/v1/buckets/"+url.PathEscape(bucket)+"/lifecycle", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		writeS3Error(w, http.StatusNotFound, "NoSuchBucket", "Bucket does not exist")
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Service) handleGetBucketLifecycle(w http.ResponseWriter, r *http.Request, bucket string) {
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, s.metaURL+"/v1/buckets/"+url.PathEscape(bucket)+"/lifecycle", nil)
	resp, err := s.client.Do(req)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError", err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		writeS3Error(w, http.StatusNotFound, "NoSuchLifecycleConfiguration", "No lifecycle configuration")
		return
	}
	var cfg meta.LifecycleConfig
	_ = json.NewDecoder(resp.Body).Decode(&cfg)
	type xmlRule struct {
		ID     string `xml:"ID"`
		Prefix string `xml:"Filter>Prefix,omitempty"`
		Status string `xml:"Status"`
	}
	type lcResp struct {
		XMLName xml.Name  `xml:"LifecycleConfiguration"`
		Xmlns   string    `xml:"xmlns,attr"`
		Rules   []xmlRule `xml:"Rule"`
	}
	out := lcResp{Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/"}
	for _, rl := range cfg.Rules {
		st := "Disabled"
		if rl.Enabled {
			st = "Enabled"
		}
		out.Rules = append(out.Rules, xmlRule{ID: rl.ID, Prefix: rl.Prefix, Status: st})
	}
	writeXML(w, http.StatusOK, out)
}

func (s *Service) handleDeleteBucketLifecycle(w http.ResponseWriter, r *http.Request, bucket string) {
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodDelete, s.metaURL+"/v1/buckets/"+url.PathEscape(bucket)+"/lifecycle", nil)
	resp, err := s.client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	w.WriteHeader(http.StatusNoContent)
}
