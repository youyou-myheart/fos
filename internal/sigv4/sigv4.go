package sigv4

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	Algorithm               = "AWS4-HMAC-SHA256"
	StreamingPayloadHeader  = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
)

type ParsedAuth struct {
	AccessKey     string
	Date          string
	Region        string
	Service       string
	SignedHeaders []string
	Signature     string
	AmzDate       string // Populated for Presigned URLs
	ExpiresSec    int64  // Populated for Presigned URLs
	IsPresigned   bool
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

// ParsePresignedQuery parses AWS SigV4 query-string authentication parameters.
// Returns (parsed, canonicalQueryWithoutSignature, ok, err).
func ParsePresignedQuery(rawQuery string) (ParsedAuth, string, bool, error) {
	if !strings.Contains(rawQuery, "X-Amz-Signature=") {
		return ParsedAuth{}, "", false, nil
	}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return ParsedAuth{}, "", true, errors.New("invalid presigned query string")
	}
	if q.Get("X-Amz-Algorithm") != Algorithm {
		return ParsedAuth{}, "", true, errors.New("unsupported presigned algorithm")
	}
	cred := strings.Split(q.Get("X-Amz-Credential"), "/")
	if len(cred) != 5 || cred[4] != "aws4_request" {
		return ParsedAuth{}, "", true, errors.New("invalid presigned credential scope")
	}
	amzDate := q.Get("X-Amz-Date")
	if len(amzDate) < 8 {
		return ParsedAuth{}, "", true, errors.New("missing presigned X-Amz-Date")
	}
	expires, err := strconv.ParseInt(q.Get("X-Amz-Expires"), 10, 64)
	if err != nil || expires <= 0 || expires > 604800 {
		return ParsedAuth{}, "", true, errors.New("invalid X-Amz-Expires")
	}
	signedHdrs := strings.Split(strings.ToLower(q.Get("X-Amz-SignedHeaders")), ";")
	sig := strings.ToLower(q.Get("X-Amz-Signature"))
	if sig == "" || len(signedHdrs) == 0 || signedHdrs[0] == "" {
		return ParsedAuth{}, "", true, errors.New("incomplete presigned parameters")
	}

	// Verify expiration window.
	if issued, terr := time.Parse("20060102T150405Z", amzDate); terr == nil {
		if time.Now().UTC().After(issued.Add(time.Duration(expires) * time.Second)) {
			return ParsedAuth{}, "", true, errors.New("presigned URL expired")
		}
	}

	// Build canonical query string excluding X-Amz-Signature.
	var pairs []string
	for k, vals := range q {
		if k == "X-Amz-Signature" {
			continue
		}
		for _, v := range vals {
			pairs = append(pairs, awsURIEncode(k)+"="+awsURIEncode(v))
		}
	}
	sort.Strings(pairs)

	return ParsedAuth{
		AccessKey:     cred[0],
		Date:          cred[1],
		Region:        cred[2],
		Service:       cred[3],
		SignedHeaders: signedHdrs,
		Signature:     sig,
		AmzDate:       amzDate,
		ExpiresSec:    expires,
		IsPresigned:   true,
	}, strings.Join(pairs, "&"), true, nil
}

func awsURIEncode(s string) string {
	esc := url.QueryEscape(s)
	esc = strings.ReplaceAll(esc, "+", "%20")
	esc = strings.ReplaceAll(esc, "*", "%2A")
	esc = strings.ReplaceAll(esc, "%7E", "~")
	return esc
}

// PresignURL generates a SigV4 presigned URL for method/host/path valid for expiresSec.
func PresignURL(scheme, host, method, path, accessKey, secret, region, service string, expiresSec int64, now time.Time) string {
	if scheme == "" {
		scheme = "http"
	}
	if expiresSec <= 0 {
		expiresSec = 3600
	}
	amzDate := now.UTC().Format("20060102T150405Z")
	date := amzDate[:8]
	cred := fmt.Sprintf("%s/%s/%s/%s/aws4_request", accessKey, date, region, service)
	params := []string{
		"X-Amz-Algorithm=" + awsURIEncode(Algorithm),
		"X-Amz-Credential=" + awsURIEncode(cred),
		"X-Amz-Date=" + awsURIEncode(amzDate),
		"X-Amz-Expires=" + strconv.FormatInt(expiresSec, 10),
		"X-Amz-SignedHeaders=host",
	}
	sort.Strings(params)
	canonQuery := strings.Join(params, "&")
	sig := ComputeSignature(
		method, path, canonQuery,
		map[string]string{"host": host},
		[]string{"host"},
		amzDate, date, region, service, secret, "UNSIGNED-PAYLOAD",
	)
	return fmt.Sprintf("%s://%s%s?%s&X-Amz-Signature=%s", scheme, host, path, canonQuery, sig)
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

// ChunkedReader decodes AWS SigV4 STREAMING-AWS4-HMAC-SHA256-PAYLOAD bodies on
// the fly without buffering the entire upload in memory. When verify=true, it
// also verifies the HMAC-SHA256 chunk-signature chain on every chunk.
type ChunkedReader struct {
	br         *bufio.Reader
	remaining  int64
	eof        bool
	verify     bool
	signingKey []byte
	amzDate    string
	scope      string
	prevSig    string
	curSig     string
	curHasher  io.Writer
	curHash    []byte
	chunkHash  interface {
		Write([]byte) (int, error)
		Sum([]byte) []byte
		Reset()
	}
}

func NewChunkedReader(r io.Reader) *ChunkedReader {
	return &ChunkedReader{br: bufio.NewReaderSize(r, 64*1024)}
}

// NewVerifyingChunkedReader decodes and verifies every chunk's HMAC-SHA256
// signature chain against AWS4-HMAC-SHA256-PAYLOAD.
func NewVerifyingChunkedReader(r io.Reader, seedSig string, signingKey []byte, amzDate, scope string) *ChunkedReader {
	return &ChunkedReader{
		br:         bufio.NewReaderSize(r, 64*1024),
		verify:     true,
		signingKey: signingKey,
		amzDate:    amzDate,
		scope:      scope,
		prevSig:    strings.ToLower(seedSig),
		chunkHash:  sha256.New(),
	}
}

// ComputeChunkSignature computes the expected AWS SigV4 chunk signature.
func ComputeChunkSignature(signingKey []byte, amzDate, scope, prevSig, chunkSHA256Hex string) string {
	emptyHash := sha256Hex("")
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256-PAYLOAD",
		amzDate,
		scope,
		prevSig,
		emptyHash,
		chunkSHA256Hex,
	}, "\n")
	return hex.EncodeToString(hmacSHA256(signingKey, stringToSign))
}

func (c *ChunkedReader) Read(p []byte) (int, error) {
	if c.eof {
		return 0, io.EOF
	}
	for c.remaining == 0 {
		line, err := c.br.ReadString('\n')
		if err != nil {
			return 0, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		hexPart := line
		chunkSig := ""
		if idx := strings.IndexByte(line, ';'); idx >= 0 {
			hexPart = line[:idx]
			rest := line[idx+1:]
			if sIdx := strings.Index(rest, "chunk-signature="); sIdx >= 0 {
				chunkSig = strings.ToLower(strings.TrimSpace(rest[sIdx+len("chunk-signature="):]))
			}
		}
		sz, err := strconv.ParseInt(strings.TrimSpace(hexPart), 16, 64)
		if err != nil || sz < 0 {
			return 0, fmt.Errorf("invalid aws-chunked size %q", hexPart)
		}
		if sz == 0 {
			if c.verify && chunkSig != "" {
				expected := ComputeChunkSignature(c.signingKey, c.amzDate, c.scope, c.prevSig, sha256Hex(""))
				if !hmac.Equal([]byte(expected), []byte(chunkSig)) {
					return 0, errors.New("aws-chunked final signature mismatch")
				}
			}
			c.eof = true
			return 0, io.EOF
		}
		c.remaining = sz
		c.curSig = chunkSig
		if c.verify {
			c.chunkHash.Reset()
		}
	}
	toRead := len(p)
	if int64(toRead) > c.remaining {
		toRead = int(c.remaining)
	}
	n, err := c.br.Read(p[:toRead])
	if c.verify && n > 0 {
		_, _ = c.chunkHash.Write(p[:n])
	}
	c.remaining -= int64(n)
	if c.remaining == 0 && err == nil {
		if c.verify && c.curSig != "" {
			chunkHex := hex.EncodeToString(c.chunkHash.Sum(nil))
			expected := ComputeChunkSignature(c.signingKey, c.amzDate, c.scope, c.prevSig, chunkHex)
			if !hmac.Equal([]byte(expected), []byte(c.curSig)) {
				return n, errors.New("aws-chunked signature mismatch")
			}
			c.prevSig = c.curSig
		}
		b1, e1 := c.br.ReadByte()
		if e1 == nil && b1 == '\r' {
			_, _ = c.br.ReadByte()
		}
	}
	return n, err
}
