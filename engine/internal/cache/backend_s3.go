// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cache

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// S3Backend stores cache objects in an S3-compatible service (MinIO, SeaweedFS S3).
type S3Backend struct {
	cfg        S3Config
	baseURL    *url.URL
	httpClient *http.Client
	now        func() time.Time
}

// NewS3Backend validates S3Config and returns an S3-compatible ObjectBackend.
func NewS3Backend(cfg S3Config) (*S3Backend, error) {
	parsed, err := url.Parse(strings.TrimSpace(cfg.Endpoint))
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return nil, fmt.Errorf("%w: invalid S3 endpoint %q", ErrInvalid, cfg.Endpoint)
	}
	if parsed.Scheme == "http" && !cfg.AllowInsecureHTTP && !isLoopbackHost(parsed.Hostname()) {
		return nil, fmt.Errorf("%w: non-loopback HTTP S3 endpoint requires AllowInsecureHTTP", ErrInvalid)
	}
	if strings.TrimSpace(cfg.Bucket) == "" || strings.TrimSpace(cfg.AccessKey) == "" || strings.TrimSpace(cfg.SecretKey) == "" {
		return nil, fmt.Errorf("%w: S3 bucket, access_key, and secret_key are required", ErrInvalid)
	}
	if strings.TrimSpace(cfg.Region) == "" {
		cfg.Region = "us-east-1"
	}
	client, err := buildBackendHTTPClient(cfg.CAFile)
	if err != nil {
		return nil, err
	}
	return &S3Backend{
		cfg:        cfg,
		baseURL:    parsed,
		httpClient: client,
		now:        func() time.Time { return time.Now().UTC() },
	}, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (b *S3Backend) Name() string { return "s3" }

func (b *S3Backend) objectKey(key string) string {
	clean := strings.TrimPrefix(path.Clean("/"+strings.TrimSpace(key)), "/")
	prefix := strings.Trim(strings.TrimSpace(b.cfg.Prefix), "/")
	if prefix == "" {
		return clean
	}
	return prefix + "/" + clean
}

func (b *S3Backend) stripPrefix(fullKey string) string {
	prefix := strings.Trim(strings.TrimSpace(b.cfg.Prefix), "/")
	if prefix == "" {
		return fullKey
	}
	return strings.TrimPrefix(fullKey, prefix+"/")
}

func (b *S3Backend) buildRequest(ctx context.Context, method, fullKey string, query url.Values, body io.Reader, contentLength int64, payloadSHA256 string) (*http.Request, error) {
	u := *b.baseURL
	basePath := strings.TrimRight(u.Path, "/")
	if b.cfg.UsePathStyle || isLoopbackHost(u.Hostname()) || net.ParseIP(u.Hostname()) != nil {
		if fullKey != "" {
			u.Path = basePath + "/" + b.cfg.Bucket + "/" + fullKey
		} else {
			u.Path = basePath + "/" + b.cfg.Bucket
		}
	} else {
		u.Host = b.cfg.Bucket + "." + u.Host
		if fullKey != "" {
			u.Path = basePath + "/" + fullKey
		} else {
			u.Path = basePath + "/"
		}
	}
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	if contentLength >= 0 {
		req.ContentLength = contentLength
	}
	if payloadSHA256 == "" {
		payloadSHA256 = "UNSIGNED-PAYLOAD"
	}
	now := b.now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateScope := now.Format("20060102")
	req.Header.Set("Host", req.URL.Host)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadSHA256)

	signS3V4(req, b.cfg.AccessKey, b.cfg.SecretKey, b.cfg.Region, "s3", amzDate, dateScope, payloadSHA256)
	return req, nil
}

func signS3V4(req *http.Request, accessKey, secretKey, region, service, amzDate, dateScope, payloadHash string) {
	canonURI := awsEncodePath(req.URL.Path)
	canonQuery := awsCanonicalQuery(req.URL.Query())
	headers := map[string]string{
		"host":                 req.URL.Host,
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	keys := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	sort.Strings(keys)
	var canonHeaders, signedHeaders strings.Builder
	for i, k := range keys {
		canonHeaders.WriteString(k)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(strings.TrimSpace(headers[k]))
		canonHeaders.WriteByte('\n')
		if i > 0 {
			signedHeaders.WriteByte(';')
		}
		signedHeaders.WriteString(k)
	}
	canonReq := strings.Join([]string{
		req.Method,
		canonURI,
		canonQuery,
		canonHeaders.String(),
		signedHeaders.String(),
		payloadHash,
	}, "\n")
	credScope := dateScope + "/" + region + "/" + service + "/aws4_request"
	canonHash := sha256HexBytes([]byte(canonReq))
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + credScope + "\n" + canonHash

	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateScope)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	auth := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, credScope, signedHeaders.String(), sig)
	req.Header.Set("Authorization", auth)
}

func awsEncodePath(p string) string {
	if p == "" {
		return "/"
	}
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		parts[i] = awsURIEscape(seg)
	}
	return strings.Join(parts, "/")
}

func awsCanonicalQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pairs := make([]string, 0, len(keys))
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			pairs = append(pairs, awsURIEscape(k)+"="+awsURIEscape(v))
		}
	}
	return strings.Join(pairs, "&")
}

func awsURIEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '~' || c == '.' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func sha256HexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, msg string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(msg))
	return mac.Sum(nil)
}

func (b *S3Backend) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	req, err := b.buildRequest(ctx, http.MethodGet, b.objectKey(key), nil, nil, 0, sha256HexBytes(nil))
	if err != nil {
		return nil, 0, err
	}
	resp, err := b.httpClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	if resp.StatusCode == http.StatusNotFound {
		_ = resp.Body.Close()
		return nil, 0, ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		_ = resp.Body.Close()
		return nil, 0, fmt.Errorf("s3 GET %s: status %d: %s", key, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return resp.Body, resp.ContentLength, nil
}

func (b *S3Backend) Head(ctx context.Context, key string) (ObjectInfo, bool, error) {
	req, err := b.buildRequest(ctx, http.MethodHead, b.objectKey(key), nil, nil, 0, sha256HexBytes(nil))
	if err != nil {
		return ObjectInfo{}, false, err
	}
	resp, err := b.httpClient.Do(req)
	if err != nil {
		return ObjectInfo{}, false, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return ObjectInfo{}, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return ObjectInfo{}, false, fmt.Errorf("s3 HEAD %s: status %d", key, resp.StatusCode)
	}
	mod, _ := http.ParseTime(resp.Header.Get("Last-Modified"))
	size := resp.ContentLength
	if size < 0 {
		if cl, err := strconv.ParseInt(resp.Header.Get("Content-Length"), 10, 64); err == nil {
			size = cl
		}
	}
	return ObjectInfo{Key: key, SizeBytes: size, ModifiedAt: mod.UTC()}, true, nil
}

func (b *S3Backend) Put(ctx context.Context, key string, r io.Reader, size int64, sha256Hex string) error {
	payloadHash := sha256Hex
	if payloadHash == "" {
		payloadHash = "UNSIGNED-PAYLOAD"
	}
	req, err := b.buildRequest(ctx, http.MethodPut, b.objectKey(key), nil, r, size, payloadHash)
	if err != nil {
		return err
	}
	resp, err := b.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusNoContent {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("s3 PUT %s: status %d: %s", key, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func (b *S3Backend) Delete(ctx context.Context, key string) error {
	req, err := b.buildRequest(ctx, http.MethodDelete, b.objectKey(key), nil, nil, 0, sha256HexBytes(nil))
	if err != nil {
		return err
	}
	resp, err := b.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusOK {
		return nil
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	return fmt.Errorf("s3 DELETE %s: status %d: %s", key, resp.StatusCode, strings.TrimSpace(string(msg)))
}

func (b *S3Backend) Touch(_ context.Context, _ string, _ time.Time) error {
	// S3 objects are immutable; LRU order is maintained in the server index.
	return nil
}

type listBucketV2Result struct {
	IsTruncated           bool   `xml:"IsTruncated"`
	NextContinuationToken string `xml:"NextContinuationToken"`
	Contents              []struct {
		Key          string    `xml:"Key"`
		Size         int64     `xml:"Size"`
		LastModified time.Time `xml:"LastModified"`
	} `xml:"Contents"`
}

func (b *S3Backend) List(ctx context.Context, prefix string) ([]ObjectInfo, error) {
	fullPrefix := b.objectKey(prefix)
	if prefix == "" && strings.Trim(b.cfg.Prefix, "/") == "" {
		fullPrefix = ""
	}
	var out []ObjectInfo
	token := ""
	for {
		q := url.Values{}
		q.Set("list-type", "2")
		if fullPrefix != "" {
			q.Set("prefix", fullPrefix)
		}
		if token != "" {
			q.Set("continuation-token", token)
		}
		req, err := b.buildRequest(ctx, http.MethodGet, "", q, nil, 0, sha256HexBytes(nil))
		if err != nil {
			return nil, err
		}
		resp, err := b.httpClient.Do(req)
		if err != nil {
			return nil, err
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("s3 LIST: status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		var parsed listBucketV2Result
		if err := xml.Unmarshal(body, &parsed); err != nil {
			return nil, fmt.Errorf("s3 LIST parse: %w", err)
		}
		for _, item := range parsed.Contents {
			out = append(out, ObjectInfo{
				Key:        b.stripPrefix(item.Key),
				SizeBytes:  item.Size,
				ModifiedAt: item.LastModified.UTC(),
			})
		}
		if !parsed.IsTruncated || parsed.NextContinuationToken == "" {
			break
		}
		token = parsed.NextContinuationToken
	}
	return out, nil
}
