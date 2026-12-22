// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package cache implements a content-addressed remote Zig build and artifact
// cache service with per-repository isolation, HMAC bearer authentication,
// SHA-256 verification, bounded LRU eviction, and fail-open client sync.
package cache

import (
	"errors"
	"time"
)

const (
	// DefaultMaxTotalBytes bounds aggregate cache storage (20 GiB).
	DefaultMaxTotalBytes int64 = 20 << 30
	// DefaultMaxObjectBytes bounds a single uploaded cache object (512 MiB).
	DefaultMaxObjectBytes int64 = 512 << 20
	// DefaultTTL bounds unaccessed cache retention (14 days).
	defaultTTL = 14 * 24 * time.Hour
	// MinKeyBytes is the minimum HMAC-SHA256 signing key size.
	MinKeyBytes = 32
)

var (
	errInvalid        = errors.New("cache: invalid argument")
	errNotFound       = errors.New("cache: object not found")
	errTooLarge       = errors.New("cache: object exceeds maximum size")
	errDigestMismatch = errors.New("cache: SHA-256 digest mismatch")
	errCorruptObject  = errors.New("cache: stored object failed integrity check")
	errInvalidToken   = errors.New("cache: invalid or expired token")
	errForbidden      = errors.New("cache: token lacks repository or scope permission")
)

// Config configures the content-addressed cache store and backing storage.
type Config struct {
	Backend        string
	RootDir        string
	MaxTotalBytes  int64
	MaxRepoBytes   int64
	MaxObjectBytes int64
	TTL            time.Duration
	S3             S3Config
	AzureBlob      AzureBlobConfig
	Now            func() time.Time
}

// S3Config configures an S3-compatible backing store (MinIO, SeaweedFS S3, AWS S3).
type S3Config struct {
	Endpoint          string
	Region            string
	Bucket            string
	Prefix            string
	AccessKey         string
	SecretKey         string
	CAFile            string
	UsePathStyle      bool
	AllowInsecureHTTP bool
}

// AzureBlobConfig configures an optional Azure Blob Storage backing store.
type AzureBlobConfig struct {
	Endpoint    string
	Container   string
	Prefix      string
	AccountName string
	AccountKey  string
	SASToken    string
	CAFile      string
}

// Manifest maps a logical build/cache key to a verified content-addressed blob.
type Manifest struct {
	SchemaVersion int               `json:"schema_version"`
	Key           string            `json:"key"`
	Repository    string            `json:"repository"`
	BlobSHA256    string            `json:"blob_sha256"`
	SizeBytes     int64             `json:"size_bytes"`
	OS            string            `json:"os,omitempty"`
	Arch          string            `json:"arch,omitempty"`
	ZigVersion    string            `json:"zig_version,omitempty"`
	CreatedAt     time.Time         `json:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at"`
	Metadata      map[string]string `json:"metadata,omitempty"`
}

// PutResult reports the committed blob digest and size.
type PutResult struct {
	SHA256        string `json:"sha256"`
	SizeBytes     int64  `json:"size_bytes"`
	AlreadyExists bool   `json:"already_exists"`
	EvictedCount  int    `json:"evicted_count"`
	EvictedBytes  int64  `json:"evicted_bytes"`
}

// PruneStats summarizes expired or LRU-evicted objects.
type PruneStats struct {
	RemovedObjects   int   `json:"removed_objects"`
	RemovedManifests int   `json:"removed_manifests"`
	RemovedBytes     int64 `json:"removed_bytes"`
	RemainingBytes   int64 `json:"remaining_bytes"`
}

// RepoMetrics summarizes cache hit/bandwidth/storage telemetry for one repository.
type RepoMetrics struct {
	Repository      string  `json:"repository"`
	Hits            uint64  `json:"hits"`
	Misses          uint64  `json:"misses"`
	HitRatePercent  float64 `json:"hit_rate_percent"`
	Puts            uint64  `json:"puts"`
	Evictions       uint64  `json:"evictions"`
	CorruptObjects  uint64  `json:"corrupt_objects"`
	BytesDownloaded uint64  `json:"bytes_downloaded"`
	BytesUploaded   uint64  `json:"bytes_uploaded"`
	StoredBytes     int64   `json:"stored_bytes"`
	ObjectCount     int     `json:"object_count"`
}

// MetricsSnapshot summarizes aggregate cache telemetry for /dashboard/api/overview.
type MetricsSnapshot struct {
	Enabled            bool          `json:"enabled"`
	Backend            string        `json:"backend,omitempty"`
	Status             string        `json:"status"`
	Hits               uint64        `json:"hits"`
	Misses             uint64        `json:"misses"`
	HitRatePercent     float64       `json:"hit_rate_percent"`
	Puts               uint64        `json:"puts"`
	Evictions          uint64        `json:"evictions"`
	CorruptObjects     uint64        `json:"corrupt_objects"`
	BytesDownloaded    uint64        `json:"bytes_downloaded"`
	BytesUploaded      uint64        `json:"bytes_uploaded"`
	StoredBytes        int64         `json:"stored_bytes"`
	MaxBytes           int64         `json:"max_bytes"`
	UtilizationPercent float64       `json:"utilization_percent"`
	ObjectCount        int           `json:"object_count"`
	UpdatedAt          time.Time     `json:"updated_at"`
	Repositories       []RepoMetrics `json:"repositories,omitempty"`
}
