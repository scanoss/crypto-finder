// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or
// modify it under the terms of the GNU General Public License
// as published by the Free Software Foundation; version 2.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program; if not, write to the Free Software
// Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA.

package apiclient

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/scanoss/crypto-finder/internal/config"
	"github.com/scanoss/crypto-finder/internal/version"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

type errReadCloser struct {
	readErr  error
	closeErr error
	data     []byte
	readOnce bool
}

func (r *errReadCloser) Read(p []byte) (int, error) {
	if r.readErr != nil {
		return 0, r.readErr
	}
	if len(r.data) == 0 {
		r.readOnce = true
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	r.readOnce = true
	if len(r.data) == 0 {
		return n, io.EOF
	}
	return n, nil
}

func (r *errReadCloser) Close() error {
	return r.closeErr
}

// testLeaseHeader is a base64 lease header; the client does not verify it.
var testLeaseHeader = base64.StdEncoding.EncodeToString([]byte(`{"format":"x"}`))

func newTestClient(t *testing.T, apiKey string, handler func(http.ResponseWriter, *http.Request)) *Client {
	t.Helper()

	httpClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			recorder := httptest.NewRecorder()
			handler(recorder, req)
			if err := req.Context().Err(); err != nil {
				return nil, err
			}
			return recorder.Result(), nil
		}),
	}

	// Retries wait milliseconds, not the production backoff, so a test that
	// exhausts every retry stays fast.
	return NewClientWithHTTPClient("https://api.example.com", apiKey, httpClient).WithRetryDelay(time.Millisecond)
}

func TestNewClient(t *testing.T) {
	t.Parallel()

	client := NewClient("https://api.example.com", "test-key")

	if client == nil {
		t.Fatal("NewClient() returned nil")
	}

	if client.baseURL != "https://api.example.com" {
		t.Errorf("Expected baseURL 'https://api.example.com', got '%s'", client.baseURL)
	}

	if client.apiKey != "test-key" {
		t.Errorf("Expected apiKey 'test-key', got '%s'", client.apiKey)
	}

	if client.httpClient == nil {
		t.Error("httpClient is nil")
	}
}

func TestErrReadCloser_ReadConsumesRemainingData(t *testing.T) {
	t.Parallel()

	reader := &errReadCloser{data: []byte("abcdef")}
	buf := make([]byte, 3)

	n, err := reader.Read(buf)
	if n != 3 || err != nil {
		t.Fatalf("first Read() = (%d, %v), want (3, nil)", n, err)
	}
	if string(buf[:n]) != "abc" {
		t.Fatalf("first Read() data = %q, want %q", string(buf[:n]), "abc")
	}

	n, err = reader.Read(buf)
	if n != 3 || !errors.Is(err, io.EOF) {
		t.Fatalf("second Read() = (%d, %v), want (3, EOF)", n, err)
	}
	if string(buf[:n]) != "def" {
		t.Fatalf("second Read() data = %q, want %q", string(buf[:n]), "def")
	}

	n, err = reader.Read(buf)
	if n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("third Read() = (%d, %v), want (0, EOF)", n, err)
	}
}

func TestClient_DownloadRuleset_Success(t *testing.T) {
	t.Parallel()

	// Create minimal valid tarball
	var buf bytes.Buffer
	gzWriter := gzip.NewWriter(&buf)
	emptyTar := make([]byte, 1024)
	_, _ = gzWriter.Write(emptyTar)
	_ = gzWriter.Close()
	tarballData := buf.Bytes()

	client := newTestClient(t, "test-key", func(w http.ResponseWriter, r *http.Request) {
		// Verify request headers
		if r.Header.Get("x-api-key") != "test-key" {
			t.Error("Missing or incorrect API key header")
		}

		if r.Header.Get("user-agent") != "crypto-finder/"+version.Version {
			t.Error("Missing or incorrect User-Agent header")
		}

		// Return response with headers
		w.Header().Set("scanoss-ruleset-name", "dca")
		w.Header().Set("scanoss-ruleset-version", "v1.0.0")
		w.Header().Set("x-checksum-sha256", "abc123")
		w.Header().Set("scanoss-ruleset-created-at", "2024-01-01T00:00:00Z")
		w.Header().Set("scanoss-ruleset-lease", testLeaseHeader)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(tarballData)
	})
	ctx := context.Background()

	// Execute
	data, manifest, err := client.DownloadRuleset(ctx, "dca", "v1.0.0")
	// Assert
	if err != nil {
		t.Fatalf("DownloadRuleset() failed: %v", err)
	}

	if data == nil {
		t.Fatal("Expected non-nil data")
	}

	if len(data) == 0 {
		t.Error("Expected non-empty data")
	}

	if manifest == nil {
		t.Fatal("Expected non-nil manifest")
	}

	if manifest.Name != "dca" {
		t.Errorf("Expected manifest.Name 'dca', got '%s'", manifest.Name)
	}

	if manifest.Version != "v1.0.0" {
		t.Errorf("Expected manifest.Version 'v1.0.0', got '%s'", manifest.Version)
	}

	if manifest.ChecksumSHA256 != "abc123" {
		t.Errorf("Expected manifest.ChecksumSHA256 'abc123', got '%s'", manifest.ChecksumSHA256)
	}
	if manifest.MinCryptoFinder != "" {
		t.Errorf("manifest.MinCryptoFinder = %q without the header, want empty", manifest.MinCryptoFinder)
	}
}

// The optional min_crypto_finder header lands in the manifest.
func TestClient_DownloadRuleset_MinCryptoFinder(t *testing.T) {
	t.Parallel()

	client := newTestClient(t, "test-key", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("scanoss-ruleset-name", "dca")
		w.Header().Set("scanoss-ruleset-version", "v1.0.0")
		w.Header().Set("x-checksum-sha256", "abc123")
		w.Header().Set("scanoss-ruleset-created-at", "2024-01-01T00:00:00Z")
		w.Header().Set("scanoss-ruleset-lease", testLeaseHeader)
		w.Header().Set("scanoss-ruleset-min-crypto-finder", " 1.1.0 ")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("bundle"))
	})
	_, manifest, err := client.DownloadRuleset(context.Background(), "dca", "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if manifest.MinCryptoFinder != "1.1.0" {
		t.Errorf("manifest.MinCryptoFinder = %q, want 1.1.0", manifest.MinCryptoFinder)
	}
}

func TestClient_DownloadRuleset_404NotFound(t *testing.T) {
	t.Parallel()

	client := newTestClient(t, "test-key", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("ruleset not found"))
	})
	ctx := context.Background()

	// Execute
	_, _, err := client.DownloadRuleset(ctx, "nonexistent", "v1.0.0")

	// Assert
	if err == nil {
		t.Fatal("Expected error for 404 response")
	}

	// Check that error wraps ErrNotFound
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("Expected ErrNotFound, got: %v", err)
	}
}

func TestClient_DownloadRuleset_401Unauthorized(t *testing.T) {
	t.Parallel()

	client := newTestClient(t, "invalid-key", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("invalid API key"))
	})
	ctx := context.Background()

	// Execute
	_, _, err := client.DownloadRuleset(ctx, "dca", "latest")

	// Assert
	if err == nil {
		t.Fatal("Expected error for 401 response")
	}

	// Check that error wraps ErrUnauthorized
	if !errors.Is(err, ErrUnauthorized) {
		t.Errorf("Expected ErrUnauthorized, got: %v", err)
	}
}

func TestClient_DownloadRuleset_403Forbidden(t *testing.T) {
	t.Parallel()

	client := newTestClient(t, "test-key", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("access denied"))
	})
	ctx := context.Background()

	// Execute
	_, _, err := client.DownloadRuleset(ctx, "dca", "latest")

	// Assert
	if err == nil {
		t.Fatal("Expected error for 403 response")
	}

	// Check that error wraps ErrForbidden
	if !errors.Is(err, ErrForbidden) {
		t.Errorf("Expected ErrForbidden, got: %v", err)
	}
}

func TestClient_DownloadRuleset_500ServerError(t *testing.T) {
	t.Parallel()

	attemptCount := 0
	client := newTestClient(t, "test-key", func(w http.ResponseWriter, _ *http.Request) {
		attemptCount++
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("server error"))
	})
	ctx := context.Background()

	// Execute
	_, _, err := client.DownloadRuleset(ctx, "dca", "latest")

	// Assert
	if err == nil {
		t.Fatal("Expected error for 500 response")
	}

	// The first request plus every retry.
	if want := config.DefaultMaxRetries + 1; attemptCount != want {
		t.Errorf("Expected %d requests, got %d", want, attemptCount)
	}
}

func TestClient_DownloadRuleset_RetrySuccess(t *testing.T) {
	t.Parallel()

	attemptCount := 0

	// Create minimal valid tarball
	var buf bytes.Buffer
	gzWriter := gzip.NewWriter(&buf)
	emptyTar := make([]byte, 1024)
	_, _ = gzWriter.Write(emptyTar)
	_ = gzWriter.Close()
	tarballData := buf.Bytes()

	client := newTestClient(t, "test-key", func(w http.ResponseWriter, _ *http.Request) {
		attemptCount++

		// Fail first 2 attempts, succeed on 3rd
		if attemptCount < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		// Success on 3rd attempt
		w.Header().Set("scanoss-ruleset-name", "dca")
		w.Header().Set("scanoss-ruleset-version", "latest")
		w.Header().Set("x-checksum-sha256", "abc123")
		w.Header().Set("scanoss-ruleset-created-at", time.Now().Format(time.RFC3339))
		w.Header().Set("scanoss-ruleset-lease", testLeaseHeader)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(tarballData)
	})
	ctx := context.Background()

	// Execute
	data, manifest, err := client.DownloadRuleset(ctx, "dca", "latest")
	// Assert
	if err != nil {
		t.Fatalf("DownloadRuleset() failed: %v", err)
	}

	if data == nil {
		t.Fatal("Expected non-nil data")
	}

	if manifest == nil {
		t.Fatal("Expected non-nil manifest")
	}

	if attemptCount != 3 {
		t.Errorf("Expected 3 attempts (2 failures + 1 success), got %d", attemptCount)
	}
}

func TestClient_DownloadRuleset_ContextCancellation(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())

	client := newTestClient(t, "test-key", func(w http.ResponseWriter, _ *http.Request) {
		// Cancel context before responding
		cancel()
		time.Sleep(100 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	})

	// Execute
	_, _, err := client.DownloadRuleset(ctx, "dca", "latest")

	// Assert
	if err == nil {
		t.Fatal("Expected error due to context cancellation")
	}
}

func TestClient_DownloadRuleset_ContextCanceledDuringRetryBackoff(t *testing.T) {
	t.Parallel()

	attemptCount := 0
	ctx, cancel := context.WithCancel(context.Background())
	client := newTestClient(t, "test-key", func(w http.ResponseWriter, _ *http.Request) {
		attemptCount++
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("server error"))
		if attemptCount == 1 {
			time.AfterFunc(10*time.Millisecond, cancel)
		}
	}).WithRetryDelay(time.Hour)

	_, _, err := client.DownloadRuleset(ctx, "dca", "latest")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled during retry backoff, got %v", err)
	}
	if attemptCount != 1 {
		t.Fatalf("expected exactly one failed download before cancellation, got %d", attemptCount)
	}
}

func TestClient_DownloadRuleset_MissingHeaders(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	gzWriter := gzip.NewWriter(&buf)
	emptyTar := make([]byte, 1024)
	_, _ = gzWriter.Write(emptyTar)
	_ = gzWriter.Close()
	tarballData := buf.Bytes()

	client := newTestClient(t, "test-key", func(w http.ResponseWriter, _ *http.Request) {
		// Return 200 but without required headers
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(tarballData)
	})
	ctx := context.Background()

	// Execute
	_, _, err := client.DownloadRuleset(ctx, "dca", "latest")

	// Assert - should fail due to missing headers
	if err == nil {
		t.Fatal("Expected error for missing headers")
	}
}

func TestIsRetryable(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		err         error
		isRetryable bool
	}{
		{
			name:        "nil error",
			err:         nil,
			isRetryable: false,
		},
		{
			name:        "unauthorized error (401)",
			err:         ErrUnauthorized,
			isRetryable: false,
		},
		{
			name:        "forbidden error (403)",
			err:         ErrForbidden,
			isRetryable: false,
		},
		{
			name:        "not found error (404)",
			err:         ErrNotFound,
			isRetryable: false,
		},
		{
			name:        "invalid checksum error",
			err:         ErrInvalidChecksum,
			isRetryable: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := IsRetryable(tt.err)
			if result != tt.isRetryable {
				t.Errorf("IsRetryable(%v) = %v, expected %v", tt.err, result, tt.isRetryable)
			}
		})
	}
}

func TestManifest_TimezoneParsing(t *testing.T) {
	t.Parallel()

	client := newTestClient(t, "test-key", func(w http.ResponseWriter, _ *http.Request) {
		var buf bytes.Buffer
		gzWriter := gzip.NewWriter(&buf)
		emptyTar := make([]byte, 1024)
		_, _ = gzWriter.Write(emptyTar)
		_ = gzWriter.Close()

		w.Header().Set("scanoss-ruleset-name", "dca")
		w.Header().Set("scanoss-ruleset-version", "v1.0.0")
		w.Header().Set("x-checksum-sha256", "abc123")
		w.Header().Set("scanoss-ruleset-created-at", "2024-12-25T10:30:00Z")
		w.Header().Set("scanoss-ruleset-lease", testLeaseHeader)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf.Bytes())
	})
	ctx := context.Background()

	// Execute
	_, manifest, err := client.DownloadRuleset(ctx, "dca", "v1.0.0")
	// Assert
	if err != nil {
		t.Fatalf("DownloadRuleset() failed: %v", err)
	}

	expectedTime := time.Date(2024, 12, 25, 10, 30, 0, 0, time.UTC)
	if !manifest.CreatedAt.Equal(expectedTime) {
		t.Errorf("Expected CreatedAt %v, got %v", expectedTime, manifest.CreatedAt)
	}
}

func TestClient_getHeaderValue(t *testing.T) {
	t.Parallel()

	client := NewClient("https://api.example.com", "test-key")
	headers := http.Header{}
	headers.Set("Grpc-Metadata-scanoss-ruleset-name", "dca")

	value := client.getHeaderValue(headers, "scanoss-ruleset-name")
	if value != "dca" {
		t.Fatalf("Expected header value 'dca', got %q", value)
	}
}

func TestClient_manifestFromHeaders_MissingHeaders(t *testing.T) {
	t.Parallel()

	client := NewClient("https://api.example.com", "test-key")
	headers := http.Header{}
	headers.Set("scanoss-ruleset-name", "dca")
	headers.Set("scanoss-ruleset-version", "v1.0.0")
	headers.Set("x-checksum-sha256", "abc123")

	_, err := client.manifestFromHeaders(headers)
	if err == nil {
		t.Fatal("Expected error for missing created-at header")
	}
}

func TestClient_manifestFromHeaders_MissingVersionAndChecksum(t *testing.T) {
	t.Parallel()

	client := NewClient("https://api.example.com", "test-key")

	versionHeaders := http.Header{}
	versionHeaders.Set("scanoss-ruleset-name", "dca")
	versionHeaders.Set("x-checksum-sha256", "abc123")
	versionHeaders.Set("scanoss-ruleset-created-at", "2024-01-01T00:00:00Z")

	if _, err := client.manifestFromHeaders(versionHeaders); err == nil || !strings.Contains(err.Error(), "scanoss-ruleset-version") {
		t.Fatalf("expected missing version header error, got %v", err)
	}

	checksumHeaders := http.Header{}
	checksumHeaders.Set("scanoss-ruleset-name", "dca")
	checksumHeaders.Set("scanoss-ruleset-version", "v1.0.0")
	checksumHeaders.Set("scanoss-ruleset-created-at", "2024-01-01T00:00:00Z")

	if _, err := client.manifestFromHeaders(checksumHeaders); err == nil || !strings.Contains(err.Error(), "x-checksum-sha256") {
		t.Fatalf("expected missing checksum header error, got %v", err)
	}
}

func TestClient_manifestFromHeaders_InvalidTime(t *testing.T) {
	t.Parallel()

	client := NewClient("https://api.example.com", "test-key")
	headers := http.Header{}
	headers.Set("scanoss-ruleset-name", "dca")
	headers.Set("scanoss-ruleset-version", "v1.0.0")
	headers.Set("x-checksum-sha256", "abc123")
	headers.Set("scanoss-ruleset-created-at", "not-a-time")

	_, err := client.manifestFromHeaders(headers)
	if err == nil {
		t.Fatal("Expected error for invalid created-at header")
	}
}

func TestClient_handleHTTPError_Default(t *testing.T) {
	t.Parallel()

	client := NewClient("https://api.example.com", "test-key")
	resp := &http.Response{
		StatusCode: http.StatusTeapot,
		Status:     "418 I'm a teapot",
		Body:       io.NopCloser(strings.NewReader("")),
	}

	err := client.handleHTTPError(resp, "https://api.example.com/teapot")
	if err == nil {
		t.Fatal("Expected error for teapot response")
	}

	var httpErr *HTTPError
	if !errors.As(err, &httpErr) {
		t.Fatalf("Expected HTTPError type, got %T", err)
	}

	if httpErr.Message != "418 I'm a teapot" {
		t.Fatalf("Expected message fallback to status, got %q", httpErr.Message)
	}
}

func TestClient_handleHTTPError_ReadBodyFailure(t *testing.T) {
	t.Parallel()

	client := NewClient("https://api.example.com", "test-key")
	resp := &http.Response{
		StatusCode: http.StatusBadGateway,
		Status:     "502 Bad Gateway",
		Body: &errReadCloser{
			readErr: errors.New("read failed"),
		},
	}

	err := client.handleHTTPError(resp, "https://api.example.com/gateway")
	if err == nil || !strings.Contains(err.Error(), "failed to read response body") {
		t.Fatalf("expected read body failure, got %v", err)
	}
}

func TestClient_doDownload_TimeoutReadAndCloseErrors(t *testing.T) {
	t.Parallel()

	t.Run("timeout", func(t *testing.T) {
		httpClient := &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, context.DeadlineExceeded
			}),
		}
		client := NewClientWithHTTPClient("https://api.example.com", "test-key", httpClient)
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()

		_, _, err := client.doDownload(ctx, "https://api.example.com/v3/cryptography/rulesets/dca/latest/download")
		if !errors.Is(err, ErrTimeout) {
			t.Fatalf("expected ErrTimeout, got %v", err)
		}
	})

	t.Run("read body failure", func(t *testing.T) {
		httpClient := &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				headers := http.Header{}
				headers.Set("scanoss-ruleset-name", "dca")
				headers.Set("scanoss-ruleset-version", "v1.0.0")
				headers.Set("x-checksum-sha256", "abc123")
				headers.Set("scanoss-ruleset-created-at", "2024-01-01T00:00:00Z")
				headers.Set("scanoss-ruleset-lease", testLeaseHeader)
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     headers,
					Body:       &errReadCloser{readErr: errors.New("read failed")},
				}, nil
			}),
		}
		client := NewClientWithHTTPClient("https://api.example.com", "test-key", httpClient)

		_, _, err := client.doDownload(context.Background(), "https://api.example.com/v3/cryptography/rulesets/dca/latest/download")
		if err == nil || !strings.Contains(err.Error(), "failed to read response body") {
			t.Fatalf("expected read body failure, got %v", err)
		}
	})

	t.Run("close body failure", func(t *testing.T) {
		httpClient := &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				headers := http.Header{}
				headers.Set("scanoss-ruleset-name", "dca")
				headers.Set("scanoss-ruleset-version", "v1.0.0")
				headers.Set("x-checksum-sha256", "abc123")
				headers.Set("scanoss-ruleset-created-at", "2024-01-01T00:00:00Z")
				headers.Set("scanoss-ruleset-lease", testLeaseHeader)
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     headers,
					Body: &errReadCloser{
						data:     []byte("tarball"),
						closeErr: errors.New("close failed"),
					},
				}, nil
			}),
		}
		client := NewClientWithHTTPClient("https://api.example.com", "test-key", httpClient)

		_, _, err := client.doDownload(context.Background(), "https://api.example.com/v3/cryptography/rulesets/dca/latest/download")
		if err == nil || !strings.Contains(err.Error(), "failed to close response body") {
			t.Fatalf("expected close body failure, got %v", err)
		}
	})
}

func TestClient_doDownload_InvalidURL(t *testing.T) {
	t.Parallel()

	client := NewClient("https://api.example.com", "test-key")
	_, _, err := client.doDownload(context.Background(), "http://[::1")
	if err == nil || !strings.Contains(err.Error(), "failed to create request") {
		t.Fatalf("expected invalid URL request creation error, got %v", err)
	}
}
