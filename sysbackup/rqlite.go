package sysbackup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// rqliteStreamErrorTrailer is the HTTP trailer set by rqlite's handleBackup on mid-stream failure.
	rqliteStreamErrorTrailer = "X-Rqlite-Stream-Error"
)

// RqliteEndpoint holds the localhost/node HTTP URL and Basic Auth credentials for rqlite.
type RqliteEndpoint struct {
	BaseURL  string
	Username string
	Password string
	Client   *http.Client
}

// RqliteEndpointFromEnvMap resolves the rqlite HTTP base URL and Basic Auth credentials from secrets.env key/value pairs.
func RqliteEndpointFromEnvMap(env map[string]string) (RqliteEndpoint, error) {
	addr := strings.TrimSpace(env["RQLITE_ADDRESS"])
	if addr == "" {
		nodes := strings.TrimSpace(env["RQLITE_NODES"])
		if nodes != "" {
			first := strings.TrimSpace(strings.Split(nodes, ",")[0])
			addr = first
		}
	}
	if addr == "" {
		addr = "http://127.0.0.1:4001"
	}
	if !strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://") {
		addr = "http://" + addr
	}
	addr = strings.TrimRight(addr, "/")

	user := strings.TrimSpace(env["RQLITE_USERNAME"])
	pass := strings.TrimSpace(env["RQLITE_PASSWORD"])
	if user == "" || pass == "" {
		return RqliteEndpoint{}, errors.New("RQLITE_USERNAME and RQLITE_PASSWORD are required")
	}

	return RqliteEndpoint{
		BaseURL:  addr,
		Username: user,
		Password: pass,
	}, nil
}

func (ep RqliteEndpoint) httpClient(timeout time.Duration) *http.Client {
	if ep.Client != nil {
		return ep.Client
	}
	return &http.Client{Timeout: timeout}
}

// RqliteStatus summarizes readiness and Raft log index reported by GET /status.
type RqliteStatus struct {
	Ready     bool
	RaftIndex uint64
}

// FetchStatus queries GET /status on rqlite and extracts readiness and the current Raft index.
func (ep RqliteEndpoint) FetchStatus(ctx context.Context) (RqliteStatus, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep.BaseURL+"/status", nil)
	if err != nil {
		return RqliteStatus{}, err
	}
	req.SetBasicAuth(ep.Username, ep.Password)

	resp, err := ep.httpClient(15 * time.Second).Do(req)
	if err != nil {
		return RqliteStatus{}, fmt.Errorf("rqlite /status request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return RqliteStatus{}, fmt.Errorf("rqlite /status authentication failed (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return RqliteStatus{}, fmt.Errorf("rqlite /status returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return RqliteStatus{}, err
	}

	var payload map[string]interface{}
	if err := json.Unmarshal(body, &payload); err != nil {
		return RqliteStatus{}, fmt.Errorf("failed to parse rqlite /status JSON: %w", err)
	}

	var st RqliteStatus
	st.Ready = true
	if storeMap, ok := payload["store"].(map[string]interface{}); ok {
		if readyVal, exists := storeMap["ready"]; exists {
			if readyBool, ok := readyVal.(bool); ok {
				st.Ready = readyBool
			}
		}
		if raftMap, ok := storeMap["raft"].(map[string]interface{}); ok {
			if idx, ok := parseUint64Any(raftMap["applied_index"]); ok {
				st.RaftIndex = idx
			} else if idx, ok := parseUint64Any(raftMap["last_log_index"]); ok {
				st.RaftIndex = idx
			} else if idx, ok := parseUint64Any(raftMap["commit_index"]); ok {
				st.RaftIndex = idx
			}
		}
	}
	return st, nil
}

func parseUint64Any(v interface{}) (uint64, bool) {
	switch val := v.(type) {
	case string:
		u, err := strconv.ParseUint(strings.TrimSpace(val), 10, 64)
		return u, err == nil
	case float64:
		if val < 0 {
			return 0, false
		}
		return uint64(val), true
	default:
		return 0, false
	}
}

// SnapshotDownloadResult reports the size and SHA-256 of a consistent SQLite snapshot downloaded from rqlite.
type SnapshotDownloadResult struct {
	SizeBytes int64
	SHA256Hex string
}

// DownloadConsistentSnapshot streams GET /db/backup to destPath, checks the X-Rqlite-Stream-Error HTTP trailer,
// and validates the SQLite 3 magic header before returning.
func (ep RqliteEndpoint) DownloadConsistentSnapshot(ctx context.Context, destPath string) (SnapshotDownloadResult, error) {
	var res SnapshotDownloadResult

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep.BaseURL+"/db/backup", nil)
	if err != nil {
		return res, err
	}
	req.SetBasicAuth(ep.Username, ep.Password)

	resp, err := ep.httpClient(15 * time.Minute).Do(req)
	if err != nil {
		return res, fmt.Errorf("rqlite /db/backup request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return res, fmt.Errorf("rqlite /db/backup authentication failed (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return res, fmt.Errorf("rqlite /db/backup failed with HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}

	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return res, fmt.Errorf("failed creating staged snapshot %s: %w", destPath, err)
	}

	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), resp.Body)
	syncErr := f.Sync()
	closeErr := f.Close()

	if copyErr != nil {
		_ = os.Remove(destPath)
		return res, fmt.Errorf("failed reading rqlite /db/backup stream: %w", copyErr)
	}
	if streamErr := strings.TrimSpace(resp.Trailer.Get(rqliteStreamErrorTrailer)); streamErr != "" {
		_ = os.Remove(destPath)
		return res, fmt.Errorf("rqlite aborted backup mid-stream (%s): %s", rqliteStreamErrorTrailer, streamErr)
	}
	if syncErr != nil || closeErr != nil {
		_ = os.Remove(destPath)
		return res, fmt.Errorf("failed closing staged snapshot: %v", errors.Join(syncErr, closeErr))
	}

	verifiedSHA, verifiedSize, err := ValidateSQLiteFileHeader(destPath)
	if err != nil {
		_ = os.Remove(destPath)
		return res, err
	}
	if verifiedSize != n || verifiedSHA != hex.EncodeToString(h.Sum(nil)) {
		_ = os.Remove(destPath)
		return res, errors.New("staged SQLite snapshot digest mismatch")
	}

	return SnapshotDownloadResult{
		SizeBytes: verifiedSize,
		SHA256Hex: verifiedSHA,
	}, nil
}

// RestoreSQLiteSnapshot streams a verified SQLite database file into rqlite via POST /boot (single-node streaming)
// or POST /db/load (cluster / already-booted fallback).
func (ep RqliteEndpoint) RestoreSQLiteSnapshot(ctx context.Context, sqlitePath string, useBoot bool) error {
	if _, _, err := ValidateSQLiteFileHeader(sqlitePath); err != nil {
		return err
	}

	endpointPath := "/db/load"
	if useBoot {
		endpointPath = "/boot"
	}

	err := ep.postSQLiteFile(ctx, endpointPath, sqlitePath)
	if err == nil {
		return nil
	}
	if useBoot {
		// On an already-bootstrapped single-node or multi-node cluster, /boot returns HTTP 400/503;
		// fall back cleanly to /db/load.
		if loadErr := ep.postSQLiteFile(ctx, "/db/load", sqlitePath); loadErr == nil {
			return nil
		} else {
			return fmt.Errorf("rqlite restore failed via /boot (%v) and /db/load (%w)", err, loadErr)
		}
	}
	return err
}

func (ep RqliteEndpoint) postSQLiteFile(ctx context.Context, endpointPath, sqlitePath string) error {
	f, err := os.Open(sqlitePath)
	if err != nil {
		return err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.BaseURL+endpointPath, f)
	if err != nil {
		return err
	}
	req.ContentLength = info.Size()
	req.Header.Set("Content-Type", "application/octet-stream")
	req.SetBasicAuth(ep.Username, ep.Password)

	// Restoring large SQLite snapshots can take several minutes; disable short HTTP client timeouts.
	client := ep.Client
	if client == nil {
		client = &http.Client{Timeout: 0}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("rqlite %s request failed: %w", endpointPath, err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("rqlite %s returned HTTP %d: %s", endpointPath, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	// /db/load returns JSON {"results": [...]} or {"error": "..."} on HTTP 200 when an inner load error occurs.
	if len(respBody) > 0 && endpointPath == "/db/load" {
		var loadResp struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(respBody, &loadResp) == nil && strings.TrimSpace(loadResp.Error) != "" {
			return fmt.Errorf("rqlite /db/load reported error: %s", loadResp.Error)
		}
	}
	return nil
}

// QueryTableCount queries SELECT COUNT(*) FROM tableName via rqlite's authenticated /db/query HTTP API.
func (ep RqliteEndpoint) QueryTableCount(ctx context.Context, tableName string) (int64, error) {
	for i := 0; i < len(tableName); i++ {
		c := tableName[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return 0, fmt.Errorf("invalid table identifier %q", tableName)
		}
	}
	queryURL := fmt.Sprintf("%s/db/query?level=strong&q=SELECT+COUNT(*)+FROM+%s", ep.BaseURL, tableName)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, queryURL, nil)
	if err != nil {
		return 0, err
	}
	req.SetBasicAuth(ep.Username, ep.Password)

	resp, err := ep.httpClient(15 * time.Second).Do(req)
	if err != nil {
		return 0, fmt.Errorf("rqlite /db/query failed for %s: %w", tableName, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("rqlite /db/query returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var qr struct {
		Results []struct {
			Error  string          `json:"error"`
			Values [][]interface{} `json:"values"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &qr); err != nil {
		return 0, fmt.Errorf("failed parsing rqlite /db/query response: %w", err)
	}
	if len(qr.Results) == 0 {
		return 0, errors.New("empty results in rqlite /db/query response")
	}
	if qr.Results[0].Error != "" {
		return 0, fmt.Errorf("rqlite query error on %s: %s", tableName, qr.Results[0].Error)
	}
	if len(qr.Results[0].Values) == 0 || len(qr.Results[0].Values[0]) == 0 {
		return 0, nil
	}
	switch v := qr.Results[0].Values[0][0].(type) {
	case float64:
		return int64(v), nil
	case string:
		return strconv.ParseInt(v, 10, 64)
	default:
		return 0, fmt.Errorf("unexpected count type %T from rqlite", v)
	}
}
