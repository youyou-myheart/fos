package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

const Algorithm = "AWS4-HMAC-SHA256"

type ParsedAuth struct {
	AccessKey     string
	Date          string
	Region        string
	Service       string
	SignedHeaders []string
	Signature     string
}

// ParseAuthorization parses an AWS SigV4 Authorization header:
// AWS4-HMAC-SHA256 Credential=AK/20261221/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=...
func ParseAuthorization(header string) (ParsedAuth, error) {
	if !strings.HasPrefix(header, Algorithm+" ") {
		return ParsedAuth{}, errors.New("unsupported authorization scheme")
	}
	rest := strings.TrimPrefix(header, Algorithm+" ")
	parts := strings.Split(rest, ",")
	var out ParsedAuth
	for _, p := range parts {
		kv := strings.SplitN(strings.TrimSpace(p), "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "Credential":
			cred := strings.Split(kv[1], "/")
			if len(cred) != 5 || cred[4] != "aws4_request" {
				return ParsedAuth{}, errors.New("invalid SigV4 credential scope")
			}
			out.AccessKey = cred[0]
			out.Date = cred[1]
			out.Region = cred[2]
			out.Service = cred[3]
		case "SignedHeaders":
			if kv[1] != "" {
				out.SignedHeaders = strings.Split(strings.ToLower(kv[1]), ";")
			}
		case "Signature":
			out.Signature = strings.ToLower(kv[1])
		}
	}
	if out.AccessKey == "" || out.Signature == "" || len(out.SignedHeaders) == 0 {
		return ParsedAuth{}, errors.New("incomplete SigV4 authorization header")
	}
	return out, nil
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func SigningKey(secret, date, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), date)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	return hmacSHA256(kService, "aws4_request")
}

func CanonicalQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	pairs := strings.Split(rawQuery, "&")
	norm := make([]string, 0, len(pairs))
	for _, p := range pairs {
		if p == "" {
			continue
		}
		if !strings.Contains(p, "=") {
			norm = append(norm, p+"=")
		} else {
			norm = append(norm, p)
		}
	}
	sort.Strings(norm)
	return strings.Join(norm, "&")
}

// ComputeSignature computes the expected SigV4 hex signature for a request.
func ComputeSignature(method, path, rawQuery string, headers map[string]string, signedHeaders []string, amzDate, date, region, service, secret, payloadHash string) string {
	if payloadHash == "" {
		payloadHash = "UNSIGNED-PAYLOAD"
	}
	lower := make(map[string]string, len(headers))
	for k, v := range headers {
		lower[strings.ToLower(k)] = strings.TrimSpace(v)
	}
	var canonicalHeaders strings.Builder
	for _, h := range signedHeaders {
		canonicalHeaders.WriteString(h)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(lower[h])
		canonicalHeaders.WriteByte('\n')
	}
	canonicalReq := strings.Join([]string{
		strings.ToUpper(method),
		path,
		CanonicalQuery(rawQuery),
		canonicalHeaders.String(),
		strings.Join(signedHeaders, ";"),
		payloadHash,
	}, "\n")
	scope := fmt.Sprintf("%s/%s/%s/aws4_request", date, region, service)
	stringToSign := strings.Join([]string{
		Algorithm,
		amzDate,
		scope,
		sha256Hex(canonicalReq),
	}, "\n")
	sig := hmacSHA256(SigningKey(secret, date, region, service), stringToSign)
	return hex.EncodeToString(sig)
}

// SignRequest signs an outgoing *http.Request with AWS4-HMAC-SHA256.
func SignRequest(req *http.Request, accessKey, secret, region, service, amzDate, payloadHash string) {
	if payloadHash == "" {
		payloadHash = "UNSIGNED-PAYLOAD"
	}
	date := amzDate[:8]
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	hdrs := map[string]string{
		"host":                 host,
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	signed := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	sig := ComputeSignature(req.Method, req.URL.EscapedPath(), req.URL.RawQuery, hdrs, signed, amzDate, date, region, service, secret, payloadHash)
	req.Header.Set("Authorization", fmt.Sprintf(
		"%s Credential=%s/%s/%s/%s/aws4_request, SignedHeaders=%s, Signature=%s",
		Algorithm, accessKey, date, region, service, strings.Join(signed, ";"), sig,
	))
}
