// arkfile-client - unified file vault management CLI with streaming crypto
// Handles both cryptographic operations and server communication in one tool.

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/arkfile/Arkfile/auth"
	"github.com/arkfile/Arkfile/cli/jsonutil"
	"github.com/arkfile/Arkfile/cli/mfa"
	"github.com/arkfile/Arkfile/cli/secureinput"
	"github.com/arkfile/Arkfile/cli/tlspolicy"
	"github.com/arkfile/Arkfile/config"
	"github.com/arkfile/Arkfile/crypto"
	"github.com/arkfile/Arkfile/utils"
)

// Password entry timeouts and limits
const (
	PasswordTimeoutInteractive     = 60 * time.Second // TTY prompt timeout
	PasswordTimeoutBatchCustom     = 2 * time.Minute  // Batch custom-password prompt wait
	PasswordTimeoutPipe            = 10 * time.Second // Piped stdin timeout
	MaxPasswordAttempts            = 3                // Max strength-check retries
	MaxBatchCustomPasswordAttempts = 3                // Per custom file per round
	MaxBatchDownloadRounds         = 3                // Retry rounds for multi-download
)

const Usage = `arkfile-client - Unified file vault CLI with streaming encryption

USAGE:
    arkfile-client [global options] command [command options]

COMMANDS:
    register          Register a new account
    setup-mfa        Setup Two-Factor Authentication (TOTP or security key)
    mfa              Manage enrolled second factors (list, remove, backup codes)
    recover-mfa      Replace a lost factor using a backup code (path B)
    generate-totp     Generate a TOTP code from a base32 secret (for scripting)
    login             Authenticate with arkfile server
    upload            Encrypt and upload a file (streaming, per-chunk AES-GCM)
    download          Download and decrypt a file (streaming, per-chunk AES-GCM)
    list-files        List files with auto-decrypted filenames
    tags              Add, remove, or replace one owner file tag
    delete-file       Permanently delete a file from the server
    share             Manage file shares (create, list, revoke, download)
    revoke-all        Revoke all sessions and refresh tokens
    share download    Download a shared file (no auth required)
    export            Export encrypted files as .arkbackup bundles (one, selected, tagged, or all)
    decrypt-blob      Decrypt or inspect .arkbackup bundles offline (no network required)
    backup-manifest   Create or verify an integrity manifest for a bundle folder (no password)
    contact-info      Manage your contact information (get, set, delete)
    billing           PAYG balance, usage, and top-ups
    subscription      Subscription plans and Subscription Bridge checkout
    generate-test-file Generate a test file for upload testing
    logout            Logout and clear session
    agent             Manage the agent (start, stop, status)
    version           Show version information

GLOBAL OPTIONS:
    --server-url URL    Server URL (default: https://localhost:8443)
    --tls-insecure      Skip TLS certificate verification (localhost only)
    --username USER     Username for authentication
    --timeout SECS      HTTP request timeout in seconds (default: 120, min: 10, max: 600)
    --verbose, -v       Verbose output
    --version, -V       Show version and git commit
    --help, -h          Show help

EXAMPLES:
    arkfile-client register --username alice12345
    arkfile-client login --username alice12345
    arkfile-client upload --file document.pdf --username alice12345
    arkfile-client upload --file document.pdf --username alice12345 --password-type custom
    arkfile-client upload --file document.pdf --username alice12345 --force
    arkfile-client upload --file document.pdf --tags 'tag-1,Food,activity'
    arkfile-client download --file-id abc123 --output document.pdf --username alice12345
    arkfile-client download --all --output-dir ./restore
    arkfile-client export --all --output-dir ./backup
    arkfile-client export --tags 'Food' --output-dir ./backup --dry-run
    arkfile-client decrypt-blob --bundle-dir ./backup --inspect
    arkfile-client decrypt-blob --bundle-dir ./backup --output-dir ./restore
    arkfile-client backup-manifest create --bundle-dir ./backup
    arkfile-client backup-manifest verify --bundle-dir ./backup
    arkfile-client list-files
    arkfile-client list-files --json
    arkfile-client list-files --tags 'Food,FUN'
    arkfile-client list-files --raw
    arkfile-client tags add --file-id abc123 Food
    arkfile-client tags add --file-id abc123 'Food, activity, FUN'
    arkfile-client tags remove --file-id abc123 Food
    arkfile-client tags replace --file-id abc123 Food FOOD
    arkfile-client share create --file-id abc123
    arkfile-client share list
    arkfile-client share download --share-id xyz --output file.pdf
    arkfile-client generate-test-file --filename test.bin --size 104857600
    arkfile-client agent start
    arkfile-client logout
`

var verbose bool

// ClientConfig holds configuration for the client
type ClientConfig struct {
	ServerURL   string `json:"server_url"`
	Username    string `json:"username"`
	TLSInsecure bool   `json:"tls_insecure"`
	TokenFile   string `json:"token_file"`
	ConfigFile  string `json:"config_file"`
	TimeoutSecs int    `json:"timeout_secs"`
}

// AuthSession holds authentication session data
type AuthSession struct {
	Username       string    `json:"username"`
	AccessToken    string    `json:"access_token"`
	RefreshToken   string    `json:"refresh_token"`
	TempToken      string    `json:"temp_token,omitempty"`
	ExpiresAt      time.Time `json:"expires_at"`
	ServerURL      string    `json:"server_url"`
	SessionCreated time.Time `json:"session_created"`
}

// HTTPClient wraps http.Client with additional functionality
type HTTPClient struct {
	client  *http.Client
	baseURL string
	verbose bool
}

// Response represents a generic API response
type Response struct {
	Success               bool                   `json:"success"`
	Message               string                 `json:"message"`
	Data                  map[string]interface{} `json:"data"`
	Error                 string                 `json:"error"`
	TempToken             string                 `json:"temp_token"`
	SessionKey            string                 `json:"session_key"`
	RequiresMFA           bool                   `json:"requires_mfa"`
	Token                 string                 `json:"token"`
	RefreshToken          string                 `json:"refresh_token"`
	ExpiresAt             time.Time              `json:"expires_at"`
	SessionID             string                 `json:"session_id"`
	FileID                string                 `json:"file_id"`
	StorageID             string                 `json:"storage_id"`
	EncryptedStreamSHA256 string                 `json:"encrypted_stream_sha256"`
}

// ServerFileInfo represents file metadata from server response.
//
// OwnerUsername is required to reconstruct the metadata AAD when
// decrypting `encrypted_filename`, `encrypted_sha256sum`,
// `encrypted_password_hint`, and `encrypted_tags`. For owner-only
// endpoints it equals the authenticated user, but the server is the
// authority on this value so it is taken from the response.
type ServerFileInfo struct {
	FileID                string `json:"file_id"`
	StorageID             string `json:"storage_id"`
	OwnerUsername         string `json:"owner_username"`
	EncryptedPasswordHint string `json:"encrypted_password_hint,omitempty"`
	PasswordHintNonce     string `json:"password_hint_nonce,omitempty"`
	EncryptedTags         string `json:"encrypted_tags,omitempty"`
	TagsNonce             string `json:"tags_nonce,omitempty"`
	TagsRevision          int64  `json:"tags_revision"`
	PasswordType          string `json:"password_type"`
	FilenameNonce         string `json:"filename_nonce"`
	EncryptedFilename     string `json:"encrypted_filename"`
	SHA256Nonce           string `json:"sha256sum_nonce"`
	EncryptedSHA256       string `json:"encrypted_sha256sum"`
	EncryptedFEK          string `json:"encrypted_fek"`
	SizeBytes             int64  `json:"size_bytes"`
	SizeReadable          string `json:"size_readable"`
	UploadDate            string `json:"upload_date"`
	ChunkCount            int64  `json:"chunk_count"`
	ChunkSizeBytes        int64  `json:"chunk_size_bytes"`
}

// ServerFileListResponse represents the server's file list response format
type ServerFileListResponse struct {
	Files      []ServerFileInfo `json:"files"`
	Storage    interface{}      `json:"storage"`
	Limit      int              `json:"limit"`
	Returned   int              `json:"returned"`
	HasMore    bool             `json:"has_more"`
	NextCursor *string          `json:"next_cursor"`
}

var globalAgent *Agent

func main() {
	var (
		serverURL   = flag.String("server-url", "https://localhost:8443", "Server URL")
		configFile  = flag.String("config", "", "Configuration file path")
		tlsInsecure = flag.Bool("tls-insecure", false, "Skip TLS certificate verification (localhost only)")
		username    = flag.String("username", "", "Username for authentication")
		timeoutSecs = flag.Int("timeout", 120, "HTTP request timeout in seconds (min: 10, max: 600)")
		verboseFlag = flag.Bool("verbose", false, "Verbose output")
		vFlag       = flag.Bool("v", false, "Verbose output (short)")
		helpFlag    = flag.Bool("help", false, "Show help information")
		hFlag       = flag.Bool("h", false, "Show help information (short)")
		versionFlag = flag.Bool("version", false, "Show version information")
		VFlag       = flag.Bool("V", false, "Show version information (short)")
	)

	flag.Parse()

	verbose = *verboseFlag || *vFlag

	if *versionFlag || *VFlag {
		printVersion()
		return
	}

	if *helpFlag || *hFlag || flag.NArg() == 0 {
		printUsage()
		return
	}

	// Clamp timeout to valid range
	if *timeoutSecs < 10 {
		*timeoutSecs = 10
	}
	if *timeoutSecs > 600 {
		*timeoutSecs = 600
	}

	config := &ClientConfig{
		ServerURL:   *serverURL,
		Username:    strings.ToLower(strings.TrimSpace(*username)),
		TLSInsecure: *tlsInsecure,
		ConfigFile:  *configFile,
		TokenFile:   getSessionFilePath(),
		TimeoutSecs: *timeoutSecs,
	}

	if *configFile != "" {
		if err := loadConfigFile(config, *configFile); err != nil {
			logError("Failed to load config file: %v", err)
			os.Exit(1)
		}
	}

	if config.TLSInsecure {
		if err := tlspolicy.RequireLoopbackForInsecure(config.ServerURL); err != nil {
			logError("%v", err)
			os.Exit(1)
		}
	}

	client := newHTTPClient(config.ServerURL, config.TLSInsecure, config.TimeoutSecs, verbose)

	command := flag.Arg(0)
	args := flag.Args()[1:]

	// Auto-start agent for most commands
	if command != "agent" && command != "__agent-daemon" && command != "version" && command != "" {
		if err := ensureAgentRunning(); err != nil {
			logVerbose("Warning: Failed to start agent: %v", err)
		}
	}

	switch command {
	case "version", "--version":
		printVersion()
		os.Exit(0)
	case "register":
		if err := handleRegisterCommand(client, config, args); err != nil {
			logError("Registration failed: %v", err)
			os.Exit(1)
		}
	case "setup-mfa":
		if err := handleSetupMFACommand(client, config, args); err != nil {
			logError("MFA setup failed: %v", err)
			os.Exit(1)
		}
	case "mfa":
		if err := handleMFACommand(client, config, args); err != nil {
			logError("MFA command failed: %v", err)
			os.Exit(1)
		}
	case "recover-mfa":
		if err := handleRecoverMFACommand(client, config, args); err != nil {
			logError("MFA recovery failed: %v", err)
			os.Exit(1)
		}
	case "login":
		if err := handleLoginCommand(client, config, args); err != nil {
			logError("Login failed: %v", err)
			os.Exit(1)
		}
	case "upload":
		if err := handleUploadCommand(client, config, args); err != nil {
			logError("Upload failed: %v", err)
			os.Exit(1)
		}
	case "download":
		if err := handleDownloadCommand(client, config, args); err != nil {
			logError("Download failed: %v", err)
			os.Exit(1)
		}
	case "list-files":
		if err := handleListFilesCommand(client, config, args); err != nil {
			logError("List files failed: %v", err)
			os.Exit(1)
		}
	case "tags":
		if err := handleTagsCommand(client, config, args); err != nil {
			logError("Tags command failed: %v", err)
			os.Exit(1)
		}
	case "delete-file":
		if err := handleDeleteFileCommand(client, config, args); err != nil {
			logError("Delete file failed: %v", err)
			os.Exit(1)
		}
	case "share":
		if err := handleShareCommand(client, config, args); err != nil {
			logError("Share command failed: %v", err)
			os.Exit(1)
		}
	case "export":
		if err := handleExportCommand(client, config, args); err != nil {
			logError("Export failed: %v", err)
			os.Exit(1)
		}
	case "decrypt-blob":
		if err := handleDecryptBlobCommand(args); err != nil {
			logError("Decrypt failed: %v", err)
			os.Exit(1)
		}
	case "backup-manifest":
		if err := handleBackupManifestCommand(args); err != nil {
			logError("Backup manifest failed: %v", err)
			os.Exit(1)
		}
	case "generate-totp":
		if err := handleGenerateTOTPCommand(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "generate-test-file":
		if err := handleGenerateTestFileCommand(args); err != nil {
			logError("Generate test file failed: %v", err)
			os.Exit(1)
		}
	case "contact-info":
		if err := handleContactInfoCommand(client, config, args); err != nil {
			logError("Contact info failed: %v", err)
			os.Exit(1)
		}
	case "billing":
		if err := handleBillingCommand(client, config, args); err != nil {
			logError("Billing command failed: %v", err)
			os.Exit(1)
		}
	case "subscription":
		if err := handleSubscriptionCommand(client, config, args); err != nil {
			logError("Subscription command failed: %v", err)
			os.Exit(1)
		}
	case "revoke-all":
		if err := handleRevokeAllCommand(config, args); err != nil {
			logError("Revoke-all failed: %v", err)
			os.Exit(1)
		}
	case "logout":
		if err := handleLogoutCommand(client, config, args); err != nil {
			logError("Logout failed: %v", err)
			os.Exit(1)
		}
	case "agent":
		if err := handleAgentCommand(args); err != nil {
			logError("Agent command failed: %v", err)
			os.Exit(1)
		}
	case "__agent-daemon":
		// Internal command: run agent in foreground as a daemon process.
		// Not intended for direct user invocation -- used by ensureAgentRunning().
		agent, err := NewAgent()
		if err != nil {
			logError("Agent daemon failed: %v", err)
			os.Exit(1)
		}
		if err := agent.Start(); err != nil {
			logError("Agent daemon failed: %v", err)
			os.Exit(1)
		}
		// If Start() returned nil because agent was already running,
		// this process did not start a new listener. Exit immediately
		// to avoid zombie daemon processes blocking on stopChan forever.
		if agent.listener == nil {
			os.Exit(0)
		}
		// Block until agent is stopped via socket command (handleStop calls os.Exit directly)
		<-agent.stopChan
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", command)
		printUsage()
		os.Exit(1)
	}
}

// newHTTPClient creates a new HTTP client with TLS 1.3 and configurable timeout
func newHTTPClient(baseURL string, tlsInsecure bool, timeoutSecs int, verbose bool) *HTTPClient {
	tr := &http.Transport{
		TLSClientConfig: tlspolicy.ClientTLSConfig(tlsInsecure),
	}

	return &HTTPClient{
		client:  &http.Client{Transport: tr, Timeout: time.Duration(timeoutSecs) * time.Second},
		baseURL: strings.TrimSuffix(baseURL, "/"),
		verbose: verbose,
	}
}

// makeRequest makes an HTTP request with proper error handling
func (c *HTTPClient) makeRequest(method, endpoint string, payload interface{}, token string, headers ...string) (*Response, error) {
	url := c.baseURL + endpoint

	var body io.Reader
	if payload != nil {
		jsonData, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal request: %w", err)
		}
		body = bytes.NewBuffer(jsonData)
	}

	req, err := http.NewRequest(method, url, body)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}

	if c.verbose {
		logVerbose("Making %s request to %s", method, url)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	responseData, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	if c.verbose {
		logVerbose("Response status: %d", resp.StatusCode)
		logVerbose("Response body: %s", jsonutil.RedactSensitiveJSON(responseData))
	}

	var apiResp Response
	if err := json.Unmarshal(responseData, &apiResp); err != nil {
		return nil, fmt.Errorf("failed to parse response: %w", err)
	}
	populateResponseData(responseData, &apiResp)

	applyResponseDataFields(&apiResp)

	if resp.StatusCode >= 400 {
		if apiResp.Error == "session_idle" {
			clearExpiredLocalSession(nil)
			return &apiResp, fmt.Errorf(
				"HTTP %d: session ended after 6 hours without activity. Please run: arkfile-client login --username <user>",
				resp.StatusCode,
			)
		}
		if apiResp.Error == "session_absolute" {
			clearExpiredLocalSession(nil)
			return &apiResp, fmt.Errorf(
				"HTTP %d: session ended 24 hours after login. Please run: arkfile-client login --username <user>",
				resp.StatusCode,
			)
		}
		errMsg := apiResp.Error
		if errMsg == "" {
			errMsg = apiResp.Message
		}
		return &apiResp, fmt.Errorf("HTTP %d: %s", resp.StatusCode, errMsg)
	}

	return &apiResp, nil
}

// applyResponseDataFields copies the login and MFA fields that handlers nest
// under data onto the Response fields the rest of the client reads.
func applyResponseDataFields(apiResp *Response) {
	if apiResp == nil || apiResp.Data == nil {
		return
	}
	if val, ok := apiResp.Data["requires_mfa"].(bool); ok {
		apiResp.RequiresMFA = val
	}
	if val, ok := apiResp.Data["temp_token"].(string); ok {
		apiResp.TempToken = val
	}
	if val, ok := apiResp.Data["session_key"].(string); ok {
		apiResp.SessionKey = val
	}
	if val, ok := apiResp.Data["token"].(string); ok {
		apiResp.Token = val
	}
	if val, ok := apiResp.Data["refresh_token"].(string); ok {
		apiResp.RefreshToken = val
	}
	if val, ok := apiResp.Data["session_id"].(string); ok {
		apiResp.SessionID = val
	}
	if val, ok := apiResp.Data["file_id"].(string); ok {
		apiResp.FileID = val
	}
	if val, ok := apiResp.Data["storage_id"].(string); ok {
		apiResp.StorageID = val
	}
	if val, ok := apiResp.Data["encrypted_stream_sha256"].(string); ok {
		apiResp.EncryptedStreamSHA256 = val
	}
	if val, ok := apiResp.Data["expires_at"].(string); ok {
		if t, err := time.Parse(time.RFC3339, val); err == nil {
			apiResp.ExpiresAt = t
		} else if t, err := time.Parse(time.RFC3339Nano, val); err == nil {
			apiResp.ExpiresAt = t
		}
	}
}

// populateResponseData normalizes API payloads into Response.Data.
// Wrapped responses use {"success":true,"data":{...}}; flat endpoints
// (e.g. /api/credits) and mixed envelopes (e.g. {"success":true,"plans":[]})
// expose their fields directly on Data.
func populateResponseData(responseData []byte, apiResp *Response) {
	var raw map[string]interface{}
	if err := json.Unmarshal(responseData, &raw); err != nil {
		return
	}
	if data, ok := raw["data"].(map[string]interface{}); ok {
		apiResp.Data = data
		return
	}
	flat := make(map[string]interface{}, len(raw))
	for k, v := range raw {
		switch k {
		case "success", "message", "error":
			continue
		}
		flat[k] = v
	}
	if len(flat) > 0 {
		apiResp.Data = flat
	}
}

// fetchOpaqueServerID retrieves the OPAQUE server identity (idS) from the
// server's public /api/config/opaque endpoint. All OPAQUE participants must
// bind the exact same idS into the protocol transcript, so the CLI fetches it
// from the server rather than hardcoding it.
func (c *HTTPClient) fetchOpaqueServerID() (string, error) {
	req, err := http.NewRequest("GET", c.baseURL+"/api/config/opaque", nil)
	if err != nil {
		return "", fmt.Errorf("failed to create request: %w", err)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("unexpected status %d fetching OPAQUE server identity", resp.StatusCode)
	}

	var parsed struct {
		ServerID string `json:"server_id"`
	}
	if err := decodeJSONResponse(resp, &parsed); err != nil {
		return "", fmt.Errorf("failed to parse OPAQUE config: %w", err)
	}
	if parsed.ServerID == "" {
		return "", fmt.Errorf("server returned empty OPAQUE server identity")
	}
	return parsed.ServerID, nil
}

// decodeJSONResponse decodes a raw http.Response body into a target struct
func decodeJSONResponse(resp *http.Response, target interface{}) error {
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("failed to read response body: %w", err)
	}
	return json.Unmarshal(data, target)
}

// requireSession loads the current auth session and refreshes an access token
// that has expired or is about to. The server's idle and 24-hour limits decide
// whether the login may continue. Without a server URL (local diagnostics) an
// expired access token is refused instead.
func requireSession(config *ClientConfig) (*AuthSession, error) {
	session, err := loadAuthSession(config.TokenFile)
	if err != nil {
		return nil, fmt.Errorf("not logged in. Please run: arkfile-client login --username <user>")
	}
	if time.Until(session.ExpiresAt) >= jwtRefreshThreshold {
		return session, nil
	}
	expired := time.Now().After(session.ExpiresAt)
	if config.ServerURL == "" || session.RefreshToken == "" {
		if expired {
			return nil, fmt.Errorf("session expired. Please run: arkfile-client login --username <user>")
		}
		return session, nil
	}

	client := newHTTPClient(config.ServerURL, config.TLSInsecure, config.TimeoutSecs, verbose)
	if refreshErr := refreshSessionToken(client, session); refreshErr != nil {
		if errors.Is(refreshErr, errSessionIdle) || errors.Is(refreshErr, errSessionAbsolute) {
			return nil, refreshErr
		}
		if expired {
			return nil, fmt.Errorf("session expired. Please run: arkfile-client login --username <user>")
		}
		logVerbose("Access token refresh failed; continuing with the current token: %v", refreshErr)
	}
	return session, nil
}

// requireAccountKey gets the account key from the agent with session binding validation.
// Returns a clear error if agent is not running, key is not set, or session has expired/mismatched.
func requireAccountKey(client *HTTPClient, config *ClientConfig) ([]byte, error) {
	session, err := requireSession(config)
	if err != nil {
		return nil, err
	}

	agentClient, err := NewAgentClient()
	if err != nil {
		return nil, fmt.Errorf("failed to connect to agent: %w", err)
	}

	metadata, err := fetchAccountKDFMetadata(client, session)
	if err != nil {
		return nil, err
	}
	accountKey, err := agentClient.GetAccountKey(
		session.AccessToken,
		metadata.SaltB64,
		metadata.Profile,
	)
	if err != nil {
		return nil, fmt.Errorf("account key not available: %v\nPlease run: arkfile-client login --username <user>", err)
	}

	return accountKey, nil
}

// ============================================================
// AUTH COMMANDS
// ============================================================

func handleRegisterCommand(client *HTTPClient, config *ClientConfig, args []string) error {
	fs := flag.NewFlagSet("register", flag.ExitOnError)
	usernameFlag := fs.String("username", config.Username, "Username for registration")
	passwordStdin := fs.Bool("password-stdin", false, "Read password and confirmation from stdin (one per line)")

	fs.Usage = func() {
		fmt.Printf("Usage: arkfile-client register --username USER [--password-stdin]\n\nRegister a new account.\n")
	}

	if err := fs.Parse(args); err != nil {
		return err
	}
	defer withPasswordStdin(*passwordStdin)()

	if *usernameFlag == "" {
		return fmt.Errorf("username is required")
	}

	// Validate username before prompting for password
	if err := utils.ValidateUsername(*usernameFlag); err != nil {
		return fmt.Errorf("invalid username: %w\n\nUsername requirements: 10-50 characters, allowed: a-z 0-9 _ - . ,", err)
	}

	password, err := readPasswordWithStrengthCheck(
		fmt.Sprintf("Enter password for new user %s: ", *usernameFlag),
		"account",
	)
	if err != nil {
		return fmt.Errorf("failed to read password: %w", err)
	}

	passwordConfirm, err := readPassword("Confirm password: ")
	if err != nil {
		clearBytes(password)
		return fmt.Errorf("failed to read password confirmation: %w", err)
	}

	if !bytes.Equal(password, passwordConfirm) {
		clearBytes(password)
		clearBytes(passwordConfirm)
		return fmt.Errorf("passwords do not match")
	}
	clearBytes(passwordConfirm)

	logVerbose("Starting OPAQUE registration for user: %s", *usernameFlag)

	clientSecret, registrationRequest, err := auth.ClientCreateRegistrationRequest(password)
	if err != nil {
		clearBytes(password)
		return fmt.Errorf("failed to create registration request: %w", err)
	}
	clearBytes(password)

	regResp, err := client.makeRequest("POST", "/api/opaque/register/response", map[string]string{
		"username":             *usernameFlag,
		"registration_request": encodeBase64(registrationRequest),
	}, "")
	if err != nil {
		return fmt.Errorf("OPAQUE registration failed: %w", err)
	}

	registrationResponseB64, ok := regResp.Data["registration_response"].(string)
	if !ok {
		return fmt.Errorf("invalid server response: missing registration_response")
	}

	sessionID, ok := regResp.Data["session_id"].(string)
	if !ok || sessionID == "" {
		sessionID = regResp.SessionID
	}
	if sessionID == "" {
		return fmt.Errorf("invalid server response: missing session_id")
	}

	registrationResponse, err := decodeBase64(registrationResponseB64)
	if err != nil {
		return fmt.Errorf("failed to decode registration response: %w", err)
	}

	serverID, err := client.fetchOpaqueServerID()
	if err != nil {
		return fmt.Errorf("failed to fetch OPAQUE server identity: %w", err)
	}

	registrationRecord, _, err := auth.ClientFinalizeRegistration(clientSecret, registrationResponse, *usernameFlag, serverID)
	if err != nil {
		return fmt.Errorf("failed to finalize registration: %w", err)
	}
	accountKDFSalt, err := crypto.GeneratePasswordSalt()
	if err != nil {
		return fmt.Errorf("failed to generate Account Key salt: %w", err)
	}

	regFinalizeResp, err := client.makeRequest("POST", "/api/opaque/register/finalize", map[string]interface{}{
		"session_id":          sessionID,
		"username":            *usernameFlag,
		"registration_record": encodeBase64(registrationRecord),
		"account_kdf_salt":    encodeBase64(accountKDFSalt),
		"account_kdf_profile": int(crypto.OwnerEnvelopeKDFProfile()),
	}, "")
	if err != nil {
		return fmt.Errorf("OPAQUE registration finalization failed: %w", err)
	}

	fmt.Printf("Registration successful for user: %s\n", *usernameFlag)

	if regFinalizeResp.RequiresMFA && regFinalizeResp.TempToken != "" {
		session := &AuthSession{
			Username:       *usernameFlag,
			TempToken:      regFinalizeResp.TempToken,
			ServerURL:      config.ServerURL,
			SessionCreated: time.Now(),
			ExpiresAt:      time.Now().Add(15 * time.Minute),
		}
		if err := saveAuthSession(session, config.TokenFile); err != nil {
			logError("Warning: Failed to save session for TOTP setup: %v", err)
		} else {
			fmt.Printf("\nMFA setup required. Please run: arkfile-client setup-mfa\n")
		}
	} else {
		fmt.Printf("\nPlease login with: arkfile-client login --username %s\n", *usernameFlag)
	}

	return nil
}

func clientMFARequester(client *HTTPClient) mfa.Requester {
	return func(method, endpoint string, payload interface{}, token string) (*mfa.APIResponse, error) {
		resp, err := client.makeRequest(method, endpoint, payload, token)
		if err != nil {
			return nil, err
		}
		return &mfa.APIResponse{
			Success:      resp.Success,
			Message:      resp.Message,
			Data:         resp.Data,
			Token:        resp.Token,
			RefreshToken: resp.RefreshToken,
			ExpiresAt:    resp.ExpiresAt,
			TempToken:    resp.TempToken,
		}, nil
	}
}

func handleSetupMFACommand(client *HTTPClient, config *ClientConfig, args []string) error {
	fs := flag.NewFlagSet("setup-mfa", flag.ExitOnError)
	showSecret := fs.Bool("show-secret", false, "Only show the secret (for automation)")
	verifyCode := fs.String("verify", "", "Verify TOTP setup with a code")
	mfaMethod := fs.String("mfa-method", "", "Enrollment method: totp or webauthn")
	addSecond := fs.Bool("add-second", false, "Add a complementary second factor while logged in")
	label := fs.String("label", "", "Optional private label for a security key (max 64 printable ASCII)")

	if err := fs.Parse(args); err != nil {
		return err
	}

	session, err := loadAuthSession(config.TokenFile)
	if err != nil {
		return fmt.Errorf("not logged in (use 'arkfile-client login' or 'register'): %w", err)
	}

	token := session.TempToken
	if token == "" {
		token = session.AccessToken
	}
	if token == "" {
		return fmt.Errorf("no valid session found. Please register or login first")
	}

	if *verifyCode != "" {
		return verifyTOTP(client, config, session, token, *verifyCode)
	}

	method := mfa.Method(strings.ToLower(strings.TrimSpace(*mfaMethod)))
	result, err := mfa.RunSetup(clientMFARequester(client), mfa.SetupConfig{
		ServerURL:  config.ServerURL,
		Token:      token,
		Method:     method,
		Label:      strings.TrimSpace(*label),
		AddSecond:  *addSecond,
		ShowSecret: *showSecret,
		OnComplete: func(resp *mfa.APIResponse) error {
			if resp.Token != "" {
				session.AccessToken = resp.Token
				session.RefreshToken = resp.RefreshToken
				session.ExpiresAt = resp.ExpiresAt
				session.TempToken = ""
			}
			return saveAuthSession(session, config.TokenFile)
		},
	})
	if err != nil {
		return err
	}
	if result == nil || result.Response == nil {
		return nil
	}

	mfa.PrintSetupComplete()
	return nil
}

func verifyTOTP(client *HTTPClient, config *ClientConfig, session *AuthSession, token, code string) error {
	verifyResp, err := client.makeRequest("POST", "/api/mfa/verify", map[string]string{"code": code}, token)
	if err != nil {
		return fmt.Errorf("failed to verify TOTP code: %w", err)
	}

	if verifyResp.Token != "" {
		session.AccessToken = verifyResp.Token
		session.RefreshToken = verifyResp.RefreshToken
		session.ExpiresAt = verifyResp.ExpiresAt
		session.TempToken = ""
	}

	if err := saveAuthSession(session, config.TokenFile); err != nil {
		logError("Warning: Failed to save updated session: %v", err)
	}

	mfa.PrintSetupComplete()
	if backupCodes, ok := verifyResp.Data["backup_codes"].([]interface{}); ok {
		codes := make([]string, 0, len(backupCodes))
		for _, c := range backupCodes {
			if codeStr, ok := c.(string); ok {
				codes = append(codes, codeStr)
			}
		}
		mfa.PrintAutomationBackupCodes(codes)
	}

	return nil
}

func handleLoginCommand(client *HTTPClient, config *ClientConfig, args []string) error {
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	usernameFlag := fs.String("username", config.Username, "Username")
	saveSession := fs.Bool("save-session", true, "Save session for future use")
	keyTTL := fs.Int("key-ttl", DefaultKeyTTLHours, "Account key TTL in hours (1-4, default 1)")
	totpCode := fs.String("totp-code", "", "TOTP code for non-interactive login")
	totpSecret := fs.String("totp-secret", "", "Deprecated: durable TOTP secret on argv; prefer generate-totp + --totp-code")
	backupCode := fs.String("backup-code", "", "10-character backup code for one-shot emergency login")
	mfaMethod := fs.String("mfa-method", "", "Second factor method for login: totp or webauthn")
	credentialID := fs.String("credential-id", "", "WebAuthn credential id when multiple security keys are enrolled")
	deferMFA := fs.Bool("defer-mfa", false, "Stop after OPAQUE login with MFA challenge pending (save temp_token only)")
	nonInteractive := fs.Bool("non-interactive", false, "Don't prompt for input")
	passwordStdin := fs.Bool("password-stdin", false, "Read account password from stdin")
	cacheKey := fs.Bool("cache-key", false, "Cache account key in agent (skips prompt)")
	noCacheKey := fs.Bool("no-cache-key", false, "Do not cache account key in agent (skips prompt)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	defer withPasswordStdin(*passwordStdin)()

	if *usernameFlag == "" {
		return fmt.Errorf("username is required")
	}

	password, err := readPassword(fmt.Sprintf("Enter password for %s: ", *usernameFlag))
	if err != nil {
		return fmt.Errorf("failed to read password: %w", err)
	}

	logVerbose("Starting OPAQUE authentication for user: %s", *usernameFlag)

	clientSecret, credentialRequest, err := auth.ClientCreateCredentialRequest(password)
	if err != nil {
		clearBytes(password)
		return fmt.Errorf("failed to create credential request: %w", err)
	}
	// NOTE: Do NOT zero password here -- it is needed after OPAQUE completes
	// to derive the Argon2id account key for file encryption.

	authResp, err := client.makeRequest("POST", "/api/opaque/login/response", map[string]string{
		"username":           *usernameFlag,
		"credential_request": encodeBase64(credentialRequest),
	}, "")

	// A 409 carrying account_requires_reregistration means an operator rotated
	// this account's OPAQUE credentials. Run the one-time re-registration
	// ceremony inline; on success it yields the same MFA-pending response shape
	// as a normal login finalize, so the rest of this function is unchanged.
	var loginResp *Response
	if err != nil {
		if authResp != nil && authResp.Error == reregistrationRequiredCode {
			loginResp, err = client.performReregistration(*usernameFlag, password, authResp)
			if err != nil {
				clearBytes(password)
				return err
			}
		} else {
			clearBytes(password)
			return fmt.Errorf("OPAQUE authentication failed: %w", err)
		}
	} else {
		credentialResponseB64, ok := authResp.Data["credential_response"].(string)
		if !ok {
			clearBytes(password)
			return fmt.Errorf("invalid server response: missing credential_response")
		}

		sessionID, ok := authResp.Data["session_id"].(string)
		if !ok || sessionID == "" {
			sessionID = authResp.SessionID
		}
		if sessionID == "" {
			clearBytes(password)
			return fmt.Errorf("invalid server response: missing session_id")
		}

		credentialResponse, decErr := decodeBase64(credentialResponseB64)
		if decErr != nil {
			clearBytes(password)
			return fmt.Errorf("failed to decode credential response: %w", decErr)
		}

		serverID, idErr := client.fetchOpaqueServerID()
		if idErr != nil {
			clearBytes(password)
			return fmt.Errorf("failed to fetch OPAQUE server identity: %w", idErr)
		}

		// sk is the OPAQUE session key -- used only to prove authentication to the server.
		// It has no role in file encryption and is discarded after login finalize.
		sk, authU, _, recErr := auth.ClientRecoverCredentials(clientSecret, credentialResponse, *usernameFlag, serverID)
		if recErr != nil {
			clearBytes(password)
			return fmt.Errorf("incorrect password or account not found")
		}
		defer clearBytes(sk)

		loginResp, err = client.makeRequest("POST", "/api/opaque/login/finalize", map[string]string{
			"session_id": sessionID,
			"username":   *usernameFlag,
			"auth_u":     encodeBase64(authU),
		}, "")
		if err != nil {
			if loginResp != nil && loginResp.Error == reregistrationRequiredCode {
				loginResp, err = client.performReregistration(*usernameFlag, password, loginResp)
				if err != nil {
					clearBytes(password)
					return err
				}
			} else {
				clearBytes(password)
				return fmt.Errorf("OPAQUE authentication finalization failed: %w", err)
			}
		}
	}

	// Handle MFA second factor
	if loginResp.RequiresMFA {
		if *deferMFA {
			session := &AuthSession{
				Username:       *usernameFlag,
				TempToken:      loginResp.TempToken,
				ServerURL:      config.ServerURL,
				SessionCreated: time.Now(),
				ExpiresAt:      time.Now().Add(15 * time.Minute),
			}
			clearBytes(password)
			if *saveSession {
				if err := saveAuthSession(session, config.TokenFile); err != nil {
					return fmt.Errorf("failed to save MFA-pending session: %w", err)
				}
			}
			fmt.Println("MFA challenge pending; session saved with temp token.")
			return nil
		}

		methods := mfa.ParseMFAMethods(loginResp.Data)
		chosenMethod, chosenCredentialID, pickErr := mfa.PickLoginMethod(
			*nonInteractive,
			methods,
			mfa.Method(strings.ToLower(strings.TrimSpace(*mfaMethod))),
			strings.TrimSpace(*credentialID),
		)
		if pickErr != nil {
			clearBytes(password)
			return pickErr
		}

		mfaResp, err := mfa.CompleteLogin(clientMFARequester(client), mfa.LoginMFAConfig{
			ServerURL:      config.ServerURL,
			MFAMethod:      chosenMethod,
			CredentialID:   chosenCredentialID,
			TempToken:      loginResp.TempToken,
			TOTPCode:       *totpCode,
			TOTPSecret:     *totpSecret,
			BackupCode:     *backupCode,
			NonInteractive: *nonInteractive,
		})
		if err != nil {
			clearBytes(password)
			return err
		}

		loginResp.Token = mfaResp.Token
		loginResp.RefreshToken = mfaResp.RefreshToken
		loginResp.ExpiresAt = mfaResp.ExpiresAt
	}

	accountResp, err := client.makeRequest("GET", "/api/auth/crypto-metadata", nil, loginResp.Token)
	if err != nil {
		clearBytes(password)
		return fmt.Errorf("failed to load Account Key metadata: %w", err)
	}
	accountKDFSaltB64, ok := accountResp.Data["account_kdf_salt"].(string)
	if !ok {
		clearBytes(password)
		return fmt.Errorf("invalid account response: missing account_kdf_salt")
	}
	accountKDFProfile, ok := accountResp.Data["account_kdf_profile"].(float64)
	if !ok || int(accountKDFProfile) != int(crypto.OwnerEnvelopeKDFProfile()) {
		clearBytes(password)
		return fmt.Errorf("invalid account response: unsupported account_kdf_profile")
	}
	accountKDFSalt, err := decodeBase64(accountKDFSaltB64)
	if err != nil {
		clearBytes(password)
		return fmt.Errorf("invalid account KDF salt: %w", err)
	}
	accountKey, err := crypto.DeriveAccountPasswordKey(password, accountKDFSalt)
	clearBytes(password)
	if err != nil {
		return fmt.Errorf("failed to derive Account Key: %w", err)
	}
	defer clearBytes(accountKey)

	session := &AuthSession{
		Username:       *usernameFlag,
		AccessToken:    loginResp.Token,
		RefreshToken:   loginResp.RefreshToken,
		ExpiresAt:      loginResp.ExpiresAt,
		ServerURL:      config.ServerURL,
		SessionCreated: time.Now(),
	}

	if *saveSession {
		if err := saveAuthSession(session, config.TokenFile); err != nil {
			logError("Warning: Failed to save session: %v", err)
		}
	}

	// Clamp key TTL to valid range
	keyTTLHours := *keyTTL
	if keyTTLHours < MinKeyTTLHours {
		keyTTLHours = MinKeyTTLHours
	}
	if keyTTLHours > MaxKeyTTLHours {
		keyTTLHours = MaxKeyTTLHours
	}

	// Determine whether to cache account key in agent.
	// --cache-key: always cache (for scripted/e2e use)
	// --no-cache-key: never cache (for scripted/e2e use)
	// Neither: prompt interactively (default N for security)
	shouldCache := false
	if *cacheKey && *noCacheKey {
		return fmt.Errorf("cannot use both --cache-key and --no-cache-key")
	} else if *cacheKey {
		shouldCache = true
	} else if *noCacheKey {
		shouldCache = false
	} else if *nonInteractive {
		// Non-interactive mode without explicit flag: don't cache
		shouldCache = false
	} else {
		answer, err := secureinput.ReadLine("Cache account key in agent for this session? (y/N): ", PasswordTimeoutInteractive)
		if err != nil {
			clearBytes(password)
			return fmt.Errorf("failed to read cache preference: %w", err)
		}
		answer = strings.TrimSpace(strings.ToLower(answer))
		shouldCache = (answer == "y" || answer == "yes")
	}

	if shouldCache {
		agentClient, err := NewAgentClient()
		if err != nil {
			logVerbose("Warning: Failed to create agent client: %v", err)
		} else {
			if err := agentClient.StoreAccountKey(
				accountKey,
				*usernameFlag,
				accountKDFSaltB64,
				int(accountKDFProfile),
				session.AccessToken,
				keyTTLHours,
			); err != nil {
				logVerbose("Warning: Failed to store account key in agent: %v", err)
			} else {
				fmt.Printf("Account key cached in agent (TTL: %d hours)\n", keyTTLHours)
			}

			// Populate digest cache from existing files
			if err := populateDigestCache(client, session, accountKey, agentClient); err != nil {
				logVerbose("Warning: Failed to populate digest cache: %v", err)
			}
		}
	} else {
		logVerbose("Account key not cached (user opted out)")
	}

	fmt.Printf("Login successful for user: %s\n", *usernameFlag)
	fmt.Printf("Session expires: %s\n", session.ExpiresAt.Format("2006-01-02 15:04:05"))

	return nil
}

// populateDigestCache fetches the file list and populates the agent's digest cache
func populateDigestCache(client *HTTPClient, session *AuthSession, accountKey []byte, agentClient *AgentClient) error {
	req, err := http.NewRequest("GET", client.baseURL+"/api/files?limit=1000&offset=0", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+session.AccessToken)

	resp, err := client.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("server returned %d", resp.StatusCode)
	}

	var fileList ServerFileListResponse
	if err := decodeJSONResponse(resp, &fileList); err != nil {
		return err
	}

	cache := make(map[string]string, len(fileList.Files))
	for _, f := range fileList.Files {
		if f.EncryptedSHA256 == "" || f.SHA256Nonce == "" {
			continue
		}
		// Owner endpoint: owner_username should match the authenticated
		// user. Fall back to session.Username if the server response
		// omits it. AAD reconstruction must match what the upload path
		// used.
		owner := f.OwnerUsername
		if owner == "" {
			owner = session.Username
		}
		sha256hex, err := decryptMetadataField(
			f.EncryptedSHA256, f.SHA256Nonce, accountKey,
			f.FileID, crypto.AADFieldSha256, owner,
		)
		if err != nil {
			logVerbose("Warning: failed to decrypt sha256 for file %s: %v", f.FileID, err)
			continue
		}
		cache[f.FileID] = sha256hex
	}

	if err := agentClient.StoreDigestCache(cache, session.AccessToken); err != nil {
		return fmt.Errorf("failed to store digest cache: %w", err)
	}

	logVerbose("Digest cache populated with %d entries", len(cache))
	return nil
}

func handleLogoutCommand(client *HTTPClient, config *ClientConfig, args []string) error {
	var serverErr error
	if session, err := loadAuthSession(config.TokenFile); err == nil {
		if err := ensureFreshSessionToken(client, session, 0); err == nil {
			_, serverErr = client.makeRequest(
				"POST",
				"/api/logout",
				map[string]string{"refresh_token": session.RefreshToken},
				session.AccessToken,
			)
		} else {
			serverErr = err
		}
	}

	agentClient, err := NewAgentClient()
	if err != nil {
		logVerbose("Warning: Failed to create agent client: %v", err)
	} else {
		if err := agentClient.Clear(); err != nil {
			logVerbose("Warning: Failed to clear agent: %v", err)
		}
	}

	if err := os.Remove(config.TokenFile); err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("failed to remove session file: %w", err)
		}
	}

	if serverErr != nil && !errors.Is(serverErr, errSessionIdle) {
		return fmt.Errorf("local session cleared but server logout failed: %w", serverErr)
	}
	fmt.Println("Logged out successfully")
	return nil
}

// ============================================================
// AGENT COMMANDS
// ============================================================

func handleAgentCommand(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("subcommand required: start, stop, status")
	}

	switch args[0] {
	case "start":
		return handleAgentStart()
	case "stop":
		return handleAgentStop()
	case "status":
		return handleAgentStatus(args[1:])
	default:
		return fmt.Errorf("unknown subcommand: %s", args[0])
	}
}

func handleAgentStart() error {
	client, err := NewAgentClient()
	if err != nil {
		return fmt.Errorf("failed to create agent client: %w", err)
	}

	if err := client.Ping(); err == nil {
		fmt.Println("Agent is already running")
		return nil
	}

	agent, err := NewAgent()
	if err != nil {
		return fmt.Errorf("failed to create agent: %w", err)
	}

	if err := agent.Start(); err != nil {
		return fmt.Errorf("failed to start agent: %w", err)
	}

	globalAgent = agent
	fmt.Printf("Agent started\nSocket: %s\n", agent.GetSocketPath())
	fmt.Println("Agent is running. Press Ctrl+C to stop.")
	select {}
}

func handleAgentStop() error {
	client, err := NewAgentClient()
	if err != nil {
		return fmt.Errorf("failed to create agent client: %w", err)
	}

	// Check if agent is running
	if err := client.Ping(); err != nil {
		fmt.Println("Agent is not running")
		return nil
	}

	// Send stop command via socket.
	// handleStop in the daemon wipes all sensitive data, removes the socket,
	// and calls os.Exit(0). The client may get a connection error if the
	// daemon exits before the response is fully read -- that is expected.
	_ = client.Stop()

	// Clean up socket file if the daemon's os.Exit didn't remove it
	os.Remove(client.socketPath)

	fmt.Println("Agent stopped")
	return nil
}

func handleAgentStatus(args []string) error {
	fs := flag.NewFlagSet("agent status", flag.ExitOnError)
	showDigests := fs.Bool("show-digests", false, "Show digest cache file IDs and SHA-256 digests (diagnostic)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	client, err := NewAgentClient()
	if err != nil {
		return fmt.Errorf("failed to create agent client: %w", err)
	}

	if err := client.Ping(); err != nil {
		fmt.Println("Agent Status: NOT RUNNING")

		// Socket file audit
		if _, statErr := os.Stat(client.socketPath); os.IsNotExist(statErr) {
			fmt.Printf("Socket: %s (not found)\n", client.socketPath)
		} else {
			fmt.Printf("Socket: %s (stale, attempting removal)\n", client.socketPath)
			if rmErr := os.Remove(client.socketPath); rmErr != nil {
				fmt.Printf("Socket: CRITICAL -- failed to remove stale socket: %v\n", rmErr)
				fmt.Println("  This may indicate a permissions issue or filesystem problem.")
				fmt.Printf("  Manual action required: rm %s\n", client.socketPath)
				fmt.Println("  Until removed, the agent cannot be restarted.")
			} else {
				fmt.Println("Socket: removed successfully")
			}
		}

		// Daemon process audit -- scan /proc for orphaned __agent-daemon processes
		var orphanPIDs []string
		entries, _ := os.ReadDir("/proc")
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			cmdlinePath := filepath.Join("/proc", entry.Name(), "cmdline")
			data, readErr := os.ReadFile(cmdlinePath)
			if readErr != nil {
				continue
			}
			if strings.Contains(string(data), "__agent-daemon") {
				orphanPIDs = append(orphanPIDs, entry.Name())
			}
		}
		if len(orphanPIDs) == 0 {
			fmt.Println("Process: no daemon process detected")
		} else {
			for _, pid := range orphanPIDs {
				fmt.Printf("Process: CRITICAL -- orphaned daemon process detected (PID %s)\n", pid)
			}
			fmt.Println("  The daemon process is alive but not responding on its socket.")
			fmt.Println("  Key material may still be in process memory.")
			fmt.Printf("  Manual action required: kill %s\n", strings.Join(orphanPIDs, " "))
		}

		return nil
	}

	fmt.Println("Agent Status: RUNNING")
	fmt.Printf("Socket: %s\n", client.socketPath)

	// Fetch and display full status metadata
	status, err := client.Status()
	if err != nil {
		fmt.Printf("(Could not fetch detailed status: %v)\n", err)
		return nil
	}

	fmt.Println()
	fmt.Println("Account Key")
	if stored, ok := status["key_stored"].(bool); ok && stored {
		if v, ok := status["key_username"].(string); ok {
			fmt.Printf("  Username:       %s\n", v)
		}
		if v, ok := status["key_stored_at"].(string); ok {
			fmt.Printf("  Stored At:      %s\n", v)
		}
		if v, ok := status["key_expires_at"].(string); ok {
			fmt.Printf("  Expires At:     %s\n", v)
		}
		if v, ok := status["key_time_remaining"].(string); ok {
			fmt.Printf("  Time Remaining: %s\n", v)
		}
		if v, ok := status["key_ttl_hours"].(float64); ok {
			fmt.Printf("  TTL Hours:      %.0f\n", v)
		}
		if v, ok := status["key_mlocked"].(bool); ok {
			fmt.Printf("  Memory Locked:  %v\n", v)
		}
	} else {
		fmt.Println("  (no key stored)")
	}

	if v, ok := status["access_count"].(float64); ok {
		fmt.Printf("  Access Count:   %.0f\n", v)
	}

	if *showDigests {
		session, err := requireSession(&ClientConfig{TokenFile: getSessionFilePath()})
		if err != nil {
			return fmt.Errorf("--show-digests requires an active session: %w", err)
		}
		digestCache, err := client.GetDigestCache(session.AccessToken)
		if err != nil {
			fmt.Printf("\nDigest Cache: (error: %v)\n", err)
		} else {
			fmt.Printf("\nDigest Cache (%d entries)\n", len(digestCache))
			for fileID, sha256hex := range digestCache {
				fmt.Printf("  %s -> %s\n", fileID, sha256hex)
			}
		}
	} else if count, ok := status["digest_cache_entries"].(float64); ok {
		fmt.Printf("\nDigest Cache (%d entries)\n", int(count))
	}

	return nil
}

// ============================================================
// HELPER FUNCTIONS
// ============================================================

func printVersion() {
	fmt.Printf("arkfile-client %s (commit %s)\n", config.Version, config.GitCommit)
}

func printUsage() {
	fmt.Print(Usage)
}

func logVerbose(format string, args ...interface{}) {
	if verbose {
		fmt.Printf("[VERBOSE] "+format+"\n", args...)
	}
}

func logError(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, "[ERROR] "+format+"\n", args...)
}

func clearBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func getSessionFilePath() string {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return ".arkfile-session.json"
	}
	return filepath.Join(homeDir, ".arkfile-session.json")
}

func saveAuthSession(session *AuthSession, filePath string) error {
	data, err := json.MarshalIndent(session, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filePath, data, 0600)
}

func loadAuthSession(filePath string) (*AuthSession, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	var session AuthSession
	if err := json.Unmarshal(data, &session); err != nil {
		return nil, err
	}
	return &session, nil
}

// JWT refresh + 401-refresh-retry helpers used by long-running batch
// operations such as multi-file upload. Distinguishes fatal auth failures
// from per-file errors so a batch can continue or abort cleanly.

// jwtRefreshThreshold is how close to expiry the access token may be
// before we proactively refresh it between files in a batch. Default JWT
// lifetime is 30 minutes (utils.GetJWTTokenLifetime), so 5 minutes is a
// safe buffer for any single in-flight chunk.
const jwtRefreshThreshold = 5 * time.Minute

// errAuthExpired is returned when refresh-on-401 fails. It is fatal for
// a batch operation -- subsequent files cannot succeed until the user
// logs in again. Recognized by isFatalUploadError.
var errAuthExpired = errors.New("session expired (refresh failed)")

type sessionIdleError struct{}

func (sessionIdleError) Error() string {
	return "session ended after 6 hours without activity. Please run: arkfile-client login --username <user>"
}

func (sessionIdleError) Unwrap() error {
	return errAuthExpired
}

var errSessionIdle error = sessionIdleError{}

type sessionAbsoluteError struct{}

func (sessionAbsoluteError) Error() string {
	return "session ended 24 hours after login. Please run: arkfile-client login --username <user>"
}

func (sessionAbsoluteError) Unwrap() error {
	return errAuthExpired
}

var errSessionAbsolute error = sessionAbsoluteError{}

// errTooManyInProgressUploads matches the server's stable error code
// 'too_many_in_progress_uploads' (HTTP 429) introduced with the per-user
// in-progress upload session cap. Fatal for the current batch loop.
var errTooManyInProgressUploads = errors.New("too many uploads already in progress")

// errQuotaExceeded indicates the user's storage limit would be exceeded.
// Fatal for the batch -- every subsequent file would hit the same wall.
var errQuotaExceeded = errors.New("storage limit would be exceeded")

// errAccountDisabled indicates the account is not approved or has been
// disabled. Fatal -- nothing in the batch will succeed.
var errAccountDisabled = errors.New("account is not approved or has been disabled")

// errFileIDConflictExhausted indicates the client minted 3 successive
// UUIDv4 file_ids and each was rejected with HTTP 409 / file_id_conflict.
// This is vanishingly improbable in practice
// and indicates either a serious RNG fault on the client or a server
// state-leak issue worth flagging. Fatal for this single file upload but
// NOT for the batch -- the next file gets a fresh attempt.
var errFileIDConflictExhausted = errors.New("file_id conflict retry budget exhausted (3 attempts)")

// isFatalUploadError returns true for errors that should abort an entire
// batch rather than be recorded against a single file.
func isFatalUploadError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errAuthExpired) ||
		errors.Is(err, errTooManyInProgressUploads) ||
		errors.Is(err, errQuotaExceeded) ||
		errors.Is(err, errAccountDisabled) {
		return true
	}
	// Best-effort textual classification for upstream messages that did
	// not bubble up via our typed sentinels.
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "too_many_in_progress_uploads") {
		return true
	}
	if strings.Contains(msg, "storage limit") || strings.Contains(msg, "quota") {
		// Specifically target server "Storage limit would be exceeded"
		return true
	}
	if strings.Contains(msg, "pending approval") || strings.Contains(msg, "account disabled") {
		return true
	}
	return false
}

// refreshSessionToken calls /api/refresh, mutates the passed *AuthSession
// in place with the new tokens and expiry, and atomically rewrites the
// on-disk session file (temp + rename, mode 0600) so a process crash or
// SIGINT after rotation never leaves the on-disk state inconsistent with
// in-memory state.
//
// Returns errAuthExpired when the refresh token itself is rejected.
func refreshSessionToken(client *HTTPClient, session *AuthSession) error {
	if session == nil {
		return errAuthExpired
	}
	if session.RefreshToken == "" {
		return errAuthExpired
	}

	sessionPath := getSessionFilePath()
	unlock, lockErr := lockSessionFile(sessionPath)
	if lockErr != nil {
		logVerbose("Warning: could not lock session file for refresh: %v", lockErr)
	} else {
		defer unlock()
	}

	// Another arkfile-client process may have rotated this login while this
	// one waited for the lock. Presenting the superseded refresh token would
	// look like token reuse and revoke every device for the account, so adopt
	// the stored tokens instead.
	if stored, loadErr := loadAuthSession(sessionPath); loadErr == nil &&
		stored.Username == session.Username &&
		stored.RefreshToken != "" &&
		stored.RefreshToken != session.RefreshToken {
		session.AccessToken = stored.AccessToken
		session.RefreshToken = stored.RefreshToken
		session.ExpiresAt = stored.ExpiresAt
		if time.Until(stored.ExpiresAt) > jwtRefreshThreshold {
			return nil
		}
	}

	// Empty token argument: the refresh endpoint authenticates via the
	// refresh_token in the body, not the Authorization header.
	resp, err := client.makeRequest("POST", "/api/refresh", map[string]string{
		"refresh_token": session.RefreshToken,
	}, "")
	if err != nil {
		if resp != nil && resp.Error == "session_idle" {
			clearExpiredLocalSession(session)
			return errSessionIdle
		}
		if resp != nil && resp.Error == "session_absolute" {
			clearExpiredLocalSession(session)
			return errSessionAbsolute
		}
		// makeRequest returns an error for any 4xx/5xx; treat all of
		// these as terminal for the refresh flow.
		return fmt.Errorf("%w: %v", errAuthExpired, err)
	}

	newToken := resp.Token
	newRefresh := resp.RefreshToken
	newExpiry := resp.ExpiresAt
	if newToken == "" {
		// Defensive: server returned 200 but did not include a token.
		return fmt.Errorf("%w: refresh response missing token", errAuthExpired)
	}

	// Mutate the in-memory session before persisting. If the persist
	// step fails we still keep the in-memory session usable for the
	// remainder of this process, but we surface the error.
	previousAccessToken := session.AccessToken
	session.AccessToken = newToken
	if newRefresh != "" {
		session.RefreshToken = newRefresh
	}
	if !newExpiry.IsZero() {
		session.ExpiresAt = newExpiry
	}
	rebindAgentSession(previousAccessToken, newToken)

	if err := atomicSaveAuthSession(session, sessionPath); err != nil {
		// Log but do not fail the upload: the in-memory tokens are
		// fresh and the next call will succeed. Persistence will
		// retry on the next refresh.
		logVerbose("Warning: failed to persist rotated session file: %v", err)
	}
	return nil
}

// transferNotStartedError marks a failure that happened before any bytes of
// the current file moved, such as upload init or download metadata.
type transferNotStartedError struct {
	err error
}

func (e transferNotStartedError) Error() string { return e.err.Error() }
func (e transferNotStartedError) Unwrap() error { return e.err }

func notStarted(err error) error {
	if err == nil {
		return nil
	}
	return transferNotStartedError{err: err}
}

// batchSessionEndedSummary returns the batch notice for a server-ended login,
// or "" when err is not a session-ended error. verb is "uploaded",
// "downloaded", or "exported". filesAfterCurrent counts queued files after
// the file that failed. The notice never contains filenames.
func batchSessionEndedSummary(err error, verb string, priorSucceeded bool, filesAfterCurrent int) string {
	var parts []string
	switch {
	case errors.Is(err, errSessionAbsolute):
		parts = append(parts, "session ended 24 hours after login.")
	case errors.Is(err, errSessionIdle):
		parts = append(parts, "session ended after 6 hours without activity.")
	default:
		return ""
	}

	var notStartedErr transferNotStartedError
	if errors.As(err, &notStartedErr) {
		queued := filesAfterCurrent + 1
		if priorSucceeded {
			parts = append(parts, "The file in progress finished.", queueSentence(queued, verb, true))
		} else {
			parts = append(parts, queueSentence(queued, verb, false))
		}
	} else {
		parts = append(parts, "The file in progress did not finish.")
		if filesAfterCurrent > 0 {
			parts = append(parts, queueSentence(filesAfterCurrent, "started", true))
		}
	}
	parts = append(parts, "Please run: arkfile-client login --username <user>")
	return strings.Join(parts, " ")
}

func queueSentence(count int, verb string, other bool) string {
	noun := "files in the queue"
	single := "file in the queue"
	if other {
		noun = "other " + noun
		single = "other " + single
	}
	if count == 1 {
		return fmt.Sprintf("1 %s was not %s.", single, verb)
	}
	return fmt.Sprintf("%d %s were not %s.", count, noun, verb)
}

// unauthorizedTransferError classifies an HTTP 401 on a raw transfer request.
// A body carrying session_idle or session_absolute clears local session state
// and returns the typed error; anything else returns errAuthExpired.
func unauthorizedTransferError(session *AuthSession, body io.Reader) error {
	raw, _ := io.ReadAll(io.LimitReader(body, 4096))
	var parsed struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(raw, &parsed) == nil {
		switch parsed.Error {
		case "session_idle":
			clearExpiredLocalSession(session)
			return errSessionIdle
		case "session_absolute":
			clearExpiredLocalSession(session)
			return errSessionAbsolute
		}
	}
	return errAuthExpired
}

// refreshAfterUnauthorized handles the first 401 on a raw transfer request.
// It returns nil when a fresh access token is ready for one retry.
func refreshAfterUnauthorized(client *HTTPClient, session *AuthSession, body io.Reader) error {
	if endedErr := unauthorizedTransferError(session, body); endedErr != errAuthExpired {
		return endedErr
	}
	if refreshErr := refreshSessionToken(client, session); refreshErr != nil {
		if errors.Is(refreshErr, errAuthExpired) {
			return refreshErr
		}
		return fmt.Errorf("%w: %v", errAuthExpired, refreshErr)
	}
	return nil
}

// rebindAgentSession moves the agent's cached Account Key and digest cache to
// the rotated access token. Without it the next agent request presents an
// unknown token hash and the agent wipes the key.
func rebindAgentSession(oldAccessToken, newAccessToken string) {
	if oldAccessToken == "" || oldAccessToken == newAccessToken {
		return
	}
	agentClient, err := NewAgentClient()
	if err != nil {
		return
	}
	if err := agentClient.Ping(); err != nil {
		return
	}
	if err := agentClient.RebindSession(oldAccessToken, newAccessToken); err != nil {
		logVerbose("Agent session not rebound after refresh: %v", err)
	}
}

// atomicSaveAuthSession writes the session JSON to a sibling temp file
// and renames it over the target path. Mode is 0600 on the final file.
// rename(2) is atomic on POSIX filesystems within the same directory,
// so a partial write or crash mid-write cannot corrupt the live file.
func atomicSaveAuthSession(session *AuthSession, filePath string) error {
	data, err := json.MarshalIndent(session, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(filePath)
	tmp, err := os.CreateTemp(dir, ".arkfile-session.*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	// On any failure beyond this point, remove the temp file.
	defer func() { _ = os.Remove(tmpPath) }()

	if _, werr := tmp.Write(data); werr != nil {
		_ = tmp.Close()
		return werr
	}
	if cerr := tmp.Chmod(0600); cerr != nil {
		_ = tmp.Close()
		return cerr
	}
	if cerr := tmp.Close(); cerr != nil {
		return cerr
	}
	return os.Rename(tmpPath, filePath)
}

// ensureFreshSessionToken refreshes the session if its access token has
// fewer than `threshold` remaining before expiry. Idempotent and cheap
// when the token has plenty of time left.
//
// Threshold defaults to jwtRefreshThreshold (5 minutes) when zero is
// passed, so callers can use ensureFreshSessionToken(client, session, 0).
func ensureFreshSessionToken(client *HTTPClient, session *AuthSession, threshold time.Duration) error {
	if session == nil {
		return errAuthExpired
	}
	if threshold <= 0 {
		threshold = jwtRefreshThreshold
	}
	// If we don't know when the token expires, refresh defensively.
	if session.ExpiresAt.IsZero() {
		return refreshSessionToken(client, session)
	}
	if time.Until(session.ExpiresAt) < threshold {
		logVerbose("Access token within %s of expiry; refreshing preemptively.", threshold)
		return refreshSessionToken(client, session)
	}
	return nil
}

// makeRequestWithSession is a session-aware wrapper around makeRequest
// that performs at most one refresh-and-retry on HTTP 401 and translates
// 429 too_many_in_progress_uploads into the typed errTooManyInProgressUploads
// sentinel so batch loops can classify it as fatal.
//
// Existing call sites that don't need refresh-on-401 can keep using
// makeRequest directly. Long-running paths (upload init/chunks/complete)
// should prefer this wrapper.
func (c *HTTPClient) makeRequestWithSession(method, endpoint string, payload interface{}, session *AuthSession, headers ...string) (*Response, error) {
	if session == nil {
		return nil, errAuthExpired
	}

	resp, err := c.makeRequest(method, endpoint, payload, session.AccessToken, headers...)
	if err == nil {
		return resp, nil
	}

	// Inspect the error for HTTP status. makeRequest returns errors of
	// the form "HTTP %d: %s", and the response body is preserved on
	// resp when err is non-nil.
	errMsg := err.Error()
	is401 := strings.Contains(errMsg, "HTTP 401")
	is429 := strings.Contains(errMsg, "HTTP 429")
	is403 := strings.Contains(errMsg, "HTTP 403")

	// Classify 429 too_many_in_progress_uploads (stable server code).
	if is429 && resp != nil && (resp.Error == "too_many_in_progress_uploads" ||
		strings.Contains(strings.ToLower(resp.Message), "too_many_in_progress_uploads") ||
		strings.Contains(strings.ToLower(errMsg), "too_many_in_progress_uploads")) {
		return resp, fmt.Errorf("%w: %s", errTooManyInProgressUploads, resp.Message)
	}

	// Classify 403 quota / disabled.
	if is403 && resp != nil {
		lower := strings.ToLower(resp.Message + " " + errMsg)
		if strings.Contains(lower, "storage limit") || strings.Contains(lower, "quota") {
			return resp, fmt.Errorf("%w: %s", errQuotaExceeded, resp.Message)
		}
		if strings.Contains(lower, "pending approval") || strings.Contains(lower, "account disabled") {
			return resp, fmt.Errorf("%w: %s", errAccountDisabled, resp.Message)
		}
	}

	if !is401 {
		return resp, err
	}
	if resp != nil && resp.Error == "session_idle" {
		clearExpiredLocalSession(session)
		return resp, errSessionIdle
	}
	if resp != nil && resp.Error == "session_absolute" {
		clearExpiredLocalSession(session)
		return resp, errSessionAbsolute
	}

	// One refresh-and-retry attempt.
	if rerr := refreshSessionToken(c, session); rerr != nil {
		return resp, fmt.Errorf("%w: %v", errAuthExpired, rerr)
	}
	resp2, err2 := c.makeRequest(method, endpoint, payload, session.AccessToken, headers...)
	if err2 == nil {
		return resp2, nil
	}
	if strings.Contains(err2.Error(), "HTTP 401") {
		return resp2, fmt.Errorf("%w: still unauthorized after refresh", errAuthExpired)
	}
	return resp2, err2
}

func clearExpiredLocalSession(session *AuthSession) {
	if session != nil {
		session.AccessToken = ""
		session.RefreshToken = ""
		session.TempToken = ""
		session.ExpiresAt = time.Time{}
	}
	if agentClient, err := NewAgentClient(); err == nil {
		if err := agentClient.Clear(); err != nil {
			logVerbose("Warning: failed to clear agent after session expiry: %v", err)
		}
	}
	if err := os.Remove(getSessionFilePath()); err != nil && !os.IsNotExist(err) {
		logVerbose("Warning: failed to remove expired session file: %v", err)
	}
}

func loadConfigFile(config *ClientConfig, filePath string) error {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, config)
}

func formatFileSize(bytes int64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%d B", bytes)
	}
	div, exp := int64(unit), 0
	for n := bytes / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	units := []string{"KB", "MB", "GB", "TB"}
	if exp >= len(units) {
		return fmt.Sprintf("%d B", bytes)
	}
	return fmt.Sprintf("%.1f %s", float64(bytes)/float64(div), units[exp])
}

// encodeBase64 encodes bytes to base64 string (used for API transmission)
func encodeBase64(data []byte) string {
	return base64.StdEncoding.EncodeToString(data)
}

// decodeBase64 decodes a base64 string to bytes
func decodeBase64(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}

// passwordFromStdin is set by commands that accept --password-stdin.
// When true, readPassword reads from stdin; otherwise from the controlling terminal.
var passwordFromStdin bool

func withPasswordStdin(enabled bool) func() {
	prev := passwordFromStdin
	passwordFromStdin = enabled
	return func() { passwordFromStdin = prev }
}

// readPassword reads a password from the controlling terminal (echo off), or from
// stdin when the active command set --password-stdin.
func readPassword(prompt string) ([]byte, error) {
	return readPasswordWithTimeout(prompt, PasswordTimeoutInteractive)
}

// readPasswordWithTimeout is like readPassword but uses an explicit TTY wait limit.
func readPasswordWithTimeout(prompt string, timeout time.Duration) ([]byte, error) {
	return readPasswordWithTimeoutContext(context.Background(), prompt, timeout)
}

// readPasswordWithTimeoutContext also stops waiting when ctx is cancelled.
func readPasswordWithTimeoutContext(ctx context.Context, prompt string, timeout time.Duration) ([]byte, error) {
	if passwordFromStdin {
		return secureinput.ReadPasswordFromStdin(PasswordTimeoutPipe)
	}
	return secureinput.ReadPasswordContext(ctx, prompt, timeout)
}

// readPasswordWithStrengthCheck prompts for password, validates strength, loops until valid.
// Limited to MaxPasswordAttempts to prevent infinite loops when stdin is piped.
// Validation is deterministic: length >= minimum AND character classes >= required.
func readPasswordWithStrengthCheck(prompt, context string) ([]byte, error) {
	for attempt := 1; attempt <= MaxPasswordAttempts; attempt++ {
		password, err := readPassword(prompt)
		if err != nil {
			return nil, err
		}

		var result *crypto.PasswordValidationResult
		switch context {
		case "account":
			result = crypto.ValidateAccountPassword(string(password))
		case "custom":
			result = crypto.ValidateCustomPassword(string(password))
		case "share":
			result = crypto.ValidateSharePassword(string(password))
		default:
			result = crypto.ValidateAccountPassword(string(password))
		}

		// Display requirement checks
		printReqCheck(result.Requirements.Length.Met, result.Requirements.Length.Message)
		printReqCheck(result.Requirements.Uppercase.Met, result.Requirements.Uppercase.Message)
		printReqCheck(result.Requirements.Lowercase.Met, result.Requirements.Lowercase.Message)
		printReqCheck(result.Requirements.Number.Met, result.Requirements.Number.Message)
		printReqCheck(result.Requirements.Special.Met, result.Requirements.Special.Message)

		if result.MeetsRequirement {
			return password, nil
		}

		// Show failure reasons
		for _, reason := range result.Reasons {
			fmt.Printf("  [i] %s\n", reason)
		}

		fmt.Println()
		fmt.Printf("Password does not meet requirements. Please try again. (%d/%d attempts)\n", attempt, MaxPasswordAttempts)
		clearBytes(password)
	}
	return nil, fmt.Errorf("maximum password attempts exceeded (%d)", MaxPasswordAttempts)
}

// printReqCheck prints a single requirement check line
func printReqCheck(met bool, message string) {
	if met {
		fmt.Printf("  [OK] %s\n", message)
	} else {
		fmt.Printf("  [X] %s\n", message)
	}
}

func ensureAgentRunning() error {
	agentClient, err := NewAgentClient()
	if err != nil {
		return fmt.Errorf("failed to create agent client: %w", err)
	}

	if err := agentClient.Ping(); err == nil {
		logVerbose("Agent is already running")
		return nil
	}

	logVerbose("Starting agent daemon...")

	// Fork a separate long-lived daemon process so the agent survives
	// after the current CLI command exits.
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("failed to get executable path: %w", err)
	}

	cmd := exec.Command(exe, "__agent-daemon")
	cmd.SysProcAttr = daemonSysProcAttr() // detach from parent session
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.Stdin = nil

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to start agent daemon: %w", err)
	}

	// Wait for daemon to be ready (up to 1 second)
	for i := 0; i < 20; i++ {
		time.Sleep(50 * time.Millisecond)
		if err := agentClient.Ping(); err == nil {
			logVerbose("Agent daemon started (PID: %d)", cmd.Process.Pid)
			return nil
		}
	}

	return fmt.Errorf("agent daemon started but not responding")
}
