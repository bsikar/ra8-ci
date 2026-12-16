// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cache

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

const azureAPIVersion = "2023-11-03"

// AzureBlobBackend stores cache objects in Azure Blob Storage via SharedKey or SAS.
type AzureBlobBackend struct {
	cfg        AzureBlobConfig
	baseURL    *url.URL
	accountKey []byte
	httpClient *http.Client
	now        func() time.Time
}

// NewAzureBlobBackend validates AzureBlobConfig and creates an Azure Blob ObjectBackend.
func NewAzureBlobBackend(cfg AzureBlobConfig) (*AzureBlobBackend, error) {
	parsed, err := url.Parse(strings.TrimSpace(cfg.Endpoint))
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return nil, fmt.Errorf("%w: invalid Azure Blob endpoint %q", ErrInvalid, cfg.Endpoint)
	}
	if parsed.Scheme == "http" && !isLoopbackHost(parsed.Hostname()) {
		return nil, fmt.Errorf("%w: non-loopback HTTP Azure Blob endpoint is not allowed", ErrInvalid)
	}
	if strings.TrimSpace(cfg.Container) == "" {
		return nil, fmt.Errorf("%w: Azure Blob container is required", ErrInvalid)
	}
	var keyBytes []byte
	if strings.TrimSpace(cfg.SASToken) == "" {
		if strings.TrimSpace(cfg.AccountName) == "" || strings.TrimSpace(cfg.AccountKey) == "" {
			return nil, fmt.Errorf("%w: Azure Blob requires sas_token or account_name + account_key", ErrInvalid)
		}
		keyBytes, err = base64.StdEncoding.DecodeString(strings.TrimSpace(cfg.AccountKey))
		if err != nil {
			return nil, fmt.Errorf("%w: invalid Azure Blob account_key: %v", ErrInvalid, err)
		}
	}
	client, err := buildBackendHTTPClient(cfg.CAFile)
	if err != nil {
		return nil, err
	}
	return &AzureBlobBackend{
		cfg:        cfg,
		baseURL:    parsed,
		accountKey: keyBytes,
		httpClient: client,
		now:        func() time.Time { return time.Now().UTC() },
	}, nil
}

func (b *AzureBlobBackend) Name() string { return "azure-blob" }

func (b *AzureBlobBackend) blobPath(key string) string {
	clean := strings.TrimPrefix(path.Clean("/"+strings.TrimSpace(key)), "/")
	prefix := strings.Trim(strings.TrimSpace(b.cfg.Prefix), "/")
	if prefix == "" {
		return clean
	}
	return prefix + "/" + clean
}

func (b *AzureBlobBackend) stripPrefix(fullKey string) string {
	prefix := strings.Trim(strings.TrimSpace(b.cfg.Prefix), "/")
	if prefix == "" {
		return fullKey
	}
	return strings.TrimPrefix(fullKey, prefix+"/")
}

func (b *AzureBlobBackend) buildRequest(ctx context.Context, method, blobName string, query url.Values, body io.Reader, contentLength int64, extraHeaders map[string]string) (*http.Request, error) {
	u := *b.baseURL
	basePath := strings.TrimRight(u.Path, "/")
	if blobName != "" {
		u.Path = basePath + "/" + b.cfg.Container + "/" + blobName
	} else {
		u.Path = basePath + "/" + b.cfg.Container
	}
	if sas := strings.TrimPrefix(strings.TrimSpace(b.cfg.SASToken), "?"); sas != "" {
		sasVals, err := url.ParseQuery(sas)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid Azure SAS token", ErrInvalid)
		}
		for k, vals := range sasVals {
			for _, v := range vals {
				query.Add(k, v)
			}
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
	req.Header.Set("x-ms-version", azureAPIVersion)
	req.Header.Set("x-ms-date", b.now().UTC().Format(http.TimeFormat))
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	if len(b.accountKey) > 0 {
		signAzureSharedKey(req, b.cfg.AccountName, b.accountKey, contentLength)
	}
	return req, nil
}

func signAzureSharedKey(req *http.Request, account string, key []byte, contentLength int64) {
	cl := ""
	if contentLength > 0 {
		cl = strconv.FormatInt(contentLength, 10)
	}
	var msKeys []string
	for k := range req.Header {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-ms-") {
			msKeys = append(msKeys, lk)
		}
	}
	sort.Strings(msKeys)
	var canonHeaders strings.Builder
	for _, k := range msKeys {
		canonHeaders.WriteString(k)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(strings.TrimSpace(req.Header.Get(k)))
		canonHeaders.WriteByte('\n')
	}

	canonRes := "/" + account + req.URL.Path
	q := req.URL.Query()
	if len(q) > 0 {
		qKeys := make([]string, 0, len(q))
		for k := range q {
			qKeys = append(qKeys, strings.ToLower(k))
		}
		sort.Strings(qKeys)
		for _, k := range qKeys {
			vals := append([]string(nil), q[k]...)
			sort.Strings(vals)
			canonRes += "\n" + k + ":" + strings.Join(vals, ",")
		}
	}
	sts := strings.Join([]string{
		req.Method,
		req.Header.Get("Content-Encoding"),
		req.Header.Get("Content-Language"),
		cl,
		req.Header.Get("Content-MD5"),
		req.Header.Get("Content-Type"),
		req.Header.Get("Date"),
		req.Header.Get("If-Modified-Since"),
		req.Header.Get("If-Match"),
		req.Header.Get("If-None-Match"),
		req.Header.Get("If-Unmodified-Since"),
		req.Header.Get("Range"),
		canonHeaders.String() + canonRes,
	}, "\n")
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(sts))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	req.Header.Set("Authorization", "SharedKey "+account+":"+sig)
}

func (b *AzureBlobBackend) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	req, err := b.buildRequest(ctx, http.MethodGet, b.blobPath(key), url.Values{}, nil, -1, nil)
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
		return nil, 0, fmt.Errorf("azure GET %s: status %d: %s", key, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return resp.Body, resp.ContentLength, nil
}

func (b *AzureBlobBackend) Head(ctx context.Context, key string) (ObjectInfo, bool, error) {
	req, err := b.buildRequest(ctx, http.MethodHead, b.blobPath(key), url.Values{}, nil, -1, nil)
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
		return ObjectInfo{}, false, fmt.Errorf("azure HEAD %s: status %d", key, resp.StatusCode)
	}
	mod, _ := http.ParseTime(resp.Header.Get("Last-Modified"))
	return ObjectInfo{Key: key, SizeBytes: resp.ContentLength, ModifiedAt: mod.UTC()}, true, nil
}

func (b *AzureBlobBackend) Put(ctx context.Context, key string, r io.Reader, size int64, _ string) error {
	headers := map[string]string{
		"x-ms-blob-type": "BlockBlob",
	}
	req, err := b.buildRequest(ctx, http.MethodPut, b.blobPath(key), url.Values{}, r, size, headers)
	if err != nil {
		return err
	}
	resp, err := b.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("azure PUT %s: status %d: %s", key, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func (b *AzureBlobBackend) Delete(ctx context.Context, key string) error {
	req, err := b.buildRequest(ctx, http.MethodDelete, b.blobPath(key), url.Values{}, nil, -1, nil)
	if err != nil {
		return err
	}
	resp, err := b.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusOK {
		return nil
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	return fmt.Errorf("azure DELETE %s: status %d: %s", key, resp.StatusCode, strings.TrimSpace(string(msg)))
}

func (b *AzureBlobBackend) Touch(_ context.Context, _ string, _ time.Time) error {
	return nil
}

type azureBlobEnumeration struct {
	Blobs struct {
		Items []struct {
			Name       string `xml:"Name"`
			Properties struct {
				ContentLength int64  `xml:"Content-Length"`
				LastModified  string `xml:"Last-Modified"`
			} `xml:"Properties"`
		} `xml:"Blob"`
	} `xml:"Blobs"`
	NextMarker string `xml:"NextMarker"`
}

func (b *AzureBlobBackend) List(ctx context.Context, prefix string) ([]ObjectInfo, error) {
	fullPrefix := b.blobPath(prefix)
	if prefix == "" && strings.Trim(b.cfg.Prefix, "/") == "" {
		fullPrefix = ""
	}
	var out []ObjectInfo
	marker := ""
	for {
		q := url.Values{}
		q.Set("restype", "container")
		q.Set("comp", "list")
		if fullPrefix != "" {
			q.Set("prefix", fullPrefix)
		}
		if marker != "" {
			q.Set("marker", marker)
		}
		req, err := b.buildRequest(ctx, http.MethodGet, "", q, nil, -1, nil)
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
			return nil, fmt.Errorf("azure LIST: status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		var parsed azureBlobEnumeration
		if err := xml.Unmarshal(body, &parsed); err != nil {
			return nil, fmt.Errorf("azure LIST parse: %w", err)
		}
		for _, item := range parsed.Blobs.Items {
			mod, _ := http.ParseTime(item.Properties.LastModified)
			out = append(out, ObjectInfo{
				Key:        b.stripPrefix(item.Name),
				SizeBytes:  item.Properties.ContentLength,
				ModifiedAt: mod.UTC(),
			})
		}
		if parsed.NextMarker == "" {
			break
		}
		marker = parsed.NextMarker
	}
	return out, nil
}
