package handlers

import (
	"net/http"
	"os"
	"strings"

	"github.com/arkfile/Arkfile/auth"
	"github.com/arkfile/Arkfile/database"
	"github.com/labstack/echo/v4"
)

// RegisterRoutes initializes all routes for the application
func RegisterRoutes() {
	// CookieTokenMiddleware extracts the JWT from the session cookie (if present)
	// and injects it as an Authorization header so the JWT validators see it
	// regardless of whether the client is a browser or a non-browser caller.
	Echo.Use(CookieTokenMiddleware)

	// CSRFMiddleware enforces the double-submit cookie pattern for browser sessions.
	// Requests without an Arkfile session cookie are not affected.
	Echo.Use(CSRFMiddleware)

	// Render public pages with instance-specific canonical and social URLs.
	Echo.GET("/", func(c echo.Context) error {
		return servePublicPage(c, "client/static/index.html")
	})
	Echo.HEAD("/", func(c echo.Context) error {
		return servePublicPage(c, "client/static/index.html")
	})

	// Static assets with HEAD support
	Echo.Static("/js/dist", "client/static/js/dist")
	Echo.Static("/css", "client/static/css")
	Echo.Static("/errors", "client/static/errors")

	// Serve libopaque.js for OPAQUE authentication
	Echo.File("/js/libopaque.js", "client/static/js/libopaque.js")

	// Serve shared-init.js for share page initialization (CSP-compliant external script)
	Echo.File("/js/shared-init.js", "client/static/js/shared-init.js")

	// Serve the streaming-download Service Worker at top-level so its default
	// scope covers '/'. The SW intercepts /sw-download/<uuid> requests from
	// pages and responds with a streaming Response carrying the decrypted
	// byte stream. See client/static/js/src/sw-download.ts.
	Echo.File("/sw-download.js", "client/static/js/sw-download.js")

	// Defense-in-depth: if the SW is not active for any reason, /sw-download/<uuid>
	// requests fall through to the server. Return 404 immediately so the page's
	// anchor click fails fast rather than being misinterpreted as a real route.
	Echo.GET("/sw-download/*", func(c echo.Context) error {
		return echo.NewHTTPError(http.StatusNotFound, "Service Worker not active")
	})

	// Individual static files needed by frontend with HEAD support
	Echo.File("/favicon.ico", "client/static/favicon.ico")
	Echo.HEAD("/favicon.ico", func(c echo.Context) error {
		return c.File("client/static/favicon.ico")
	})

	Echo.File("/og-image.jpg", "client/static/noahsark-painting.jpeg")
	Echo.HEAD("/og-image.jpg", func(c echo.Context) error {
		return c.File("client/static/noahsark-painting.jpeg")
	})

	Echo.GET("/faq.html", func(c echo.Context) error {
		return servePublicPage(c, "client/static/faq.html")
	})
	Echo.HEAD("/faq.html", func(c echo.Context) error {
		return servePublicPage(c, "client/static/faq.html")
	})
	Echo.GET("/terms.html", func(c echo.Context) error {
		return servePublicPage(c, "client/static/terms.html")
	})
	Echo.HEAD("/terms.html", func(c echo.Context) error {
		return servePublicPage(c, "client/static/terms.html")
	})
	Echo.GET("/privacy.html", func(c echo.Context) error {
		return servePublicPage(c, "client/static/privacy.html")
	})
	Echo.HEAD("/privacy.html", func(c echo.Context) error {
		return servePublicPage(c, "client/static/privacy.html")
	})

	Echo.GET("/robots.txt", ServeRobots)
	Echo.HEAD("/robots.txt", ServeRobots)
	Echo.GET("/sitemap.xml", ServeSitemap)
	Echo.HEAD("/sitemap.xml", ServeSitemap)

	// Configuration endpoints (public - needed for client-side crypto)
	Echo.GET("/api/config/argon2", GetArgon2Config)
	Echo.GET("/api/config/password-requirements", GetPasswordRequirements)
	Echo.GET("/api/config/chunking", GetChunkingConfig)
	Echo.GET("/api/config/file-tags", GetFileTagsConfig)
	// OPAQUE server identity (idS); browser + CLI fetch this so all OPAQUE
	// participants bind the same server identity into the protocol transcript.
	Echo.GET("/api/config/opaque", GetOpaqueConfig)

	// Version endpoint (public)
	Echo.GET("/api/version", GetVersion)

	// OPAQUE Authentication (Multi-Step Protocol) - with rate limiting protection
	Echo.POST("/api/opaque/register/response", RegisterRateLimitMiddleware(OpaqueRegisterResponse))
	Echo.POST("/api/opaque/register/finalize", RegisterRateLimitMiddleware(OpaqueRegisterFinalize))
	Echo.POST("/api/opaque/login/response", LoginRateLimitMiddleware(OpaqueAuthResponse))
	Echo.POST("/api/opaque/login/finalize", LoginRateLimitMiddleware(OpaqueAuthFinalize))
	Echo.GET("/api/opaque/health", OpaqueHealthCheck)

	// OPAQUE re-registration ceremony - reached when an account flagged for
	// OPAQUE credential rotation signs in. Gated by the short-lived
	// re-registration handoff token (aud=arkfile-reregistration).
	Echo.POST("/api/opaque/reregister/response", RegisterRateLimitMiddleware(ReregisterResponse), auth.ReregistrationJWTMiddleware())
	Echo.POST("/api/opaque/reregister/finalize", RegisterRateLimitMiddleware(ReregisterFinalize), auth.ReregistrationJWTMiddleware())

	// Admin OPAQUE Authentication (Multi-Step Protocol) - separate endpoints with admin verification
	Echo.POST("/api/admin/login/response", DirectLocalMiddleware(LoginRateLimitMiddleware(AdminOpaqueAuthResponse)))
	Echo.POST("/api/admin/login/finalize", DirectLocalMiddleware(LoginRateLimitMiddleware(AdminOpaqueAuthFinalize)))
	Echo.POST("/api/admin/reregister/response", DirectLocalMiddleware(RegisterRateLimitMiddleware(AdminReregisterResponse)), auth.ReregistrationJWTMiddleware(), MarkedSessionMiddleware)
	Echo.POST("/api/admin/reregister/finalize", DirectLocalMiddleware(RegisterRateLimitMiddleware(AdminReregisterFinalize)), auth.ReregistrationJWTMiddleware(), MarkedSessionMiddleware)

	// Bootstrap Registration (OPAQUE) - Initial Admin Setup
	Echo.POST("/api/bootstrap/register/response", DirectLocalMiddleware(RegisterRateLimitMiddleware(BootstrapRegisterResponse)))
	Echo.POST("/api/bootstrap/register/finalize", DirectLocalMiddleware(RegisterRateLimitMiddleware(BootstrapRegisterFinalize)))

	// MFA Status - requires full authentication (standard JWT)
	auth.Echo.GET("/api/mfa/status", MFAStatus)

	// MFA Setup/Verify/Auth/Recovery/Reset - temp or dual-tier JWT depending on route
	mfaGroup := Echo.Group("/api/mfa")
	mfaGroup.POST("/recover-with-backup-code", MFARateLimitMiddleware("mfa_reset")(RecoverWithBackupCode), auth.MFAJWTMiddleware(), MarkedSessionMiddleware)
	mfaGroup.POST("/reset", MFARateLimitMiddleware("mfa_reset")(MFAReset),
		auth.MFAResetJWTMiddleware(),
		auth.FullTokenRevocationMiddleware(database.DB),
		SessionLifetimeMiddleware(database.DB),
		MarkedSessionMiddleware,
	)
	mfaGroup.POST("/setup", MFASetup, auth.MFAJWTMiddleware(), MarkedSessionMiddleware)
	mfaGroup.POST("/verify", MFARateLimitMiddleware("mfa_verify")(MFAVerify),
		auth.MFAVerifyJWTMiddleware(),
		auth.FullTokenRevocationMiddleware(database.DB),
		SessionLifetimeUnlessMFAHandoff(database.DB),
		MarkedSessionMiddleware,
	)
	mfaGroup.POST("/auth", MFARateLimitMiddleware("mfa_auth")(MFAAuth), auth.MFAJWTMiddleware(), MarkedSessionMiddleware)
	mfaGroup.POST("/webauthn/register/begin", WebAuthnRegisterBegin, auth.MFAJWTMiddleware(), MarkedSessionMiddleware)
	mfaGroup.POST("/webauthn/register/finish", MFARateLimitMiddleware("mfa_verify")(WebAuthnRegisterFinish), auth.MFAJWTMiddleware(), MarkedSessionMiddleware)
	mfaGroup.POST("/webauthn/auth/begin", WebAuthnAuthBegin, auth.MFAJWTMiddleware(), MarkedSessionMiddleware)
	mfaGroup.POST("/webauthn/auth/finish", MFARateLimitMiddleware("mfa_auth")(WebAuthnAuthFinish), auth.MFAJWTMiddleware(), MarkedSessionMiddleware)

	// Admin contacts (public - no auth required)
	Echo.GET("/api/admin-contacts", AdminContactsHandler)
	Echo.GET("/api/oob-payments", OobPaymentsHandler)

	// Session management (OPAQUE sessions)
	Echo.POST("/api/refresh", RefreshToken)
	// Logout requires authentication to prevent remote DoS or session manipulation.
	// It is registered under auth.Echo which applies JWTMiddleware + TokenRevocationMiddleware.
	auth.Echo.POST("/api/logout", Logout)

	// Create MFA-protected group for all sensitive operations.
	// Stack inherited from auth.Echo: JWTMiddleware + TokenRevocationMiddleware + RequireApproved.
	// Adds: RequireFullJWT (rejects requires_mfa=true and audience drift) + RequireMFA.
	mfaProtectedGroup := auth.Echo.Group("")
	mfaProtectedGroup.Use(auth.RequireFullJWT)
	mfaProtectedGroup.Use(RequireMFA)

	// MFA credential management (full session required)
	mfaProtectedGroup.GET("/api/mfa/credentials", ListMFACredentials)
	mfaProtectedGroup.DELETE("/api/mfa/credentials/:credential_id", DeleteMFACredential)
	mfaProtectedGroup.PATCH("/api/mfa/credentials/:credential_id/label", UpdateMFACredentialLabel)
	mfaProtectedGroup.POST("/api/mfa/backup-codes/regenerate", RegenerateMFABackupCodes)
	mfaProtectedGroup.POST("/api/mfa/credentials/totp/add", MFASetup)
	mfaProtectedGroup.POST("/api/mfa/credentials/webauthn/register/begin", WebAuthnRegisterBegin)
	mfaProtectedGroup.POST("/api/mfa/credentials/webauthn/register/finish", MFARateLimitMiddleware("mfa_verify")(WebAuthnRegisterFinish))

	// Token revocation - require MFA
	mfaProtectedGroup.POST("/api/revoke-token", RevokeToken)
	mfaProtectedGroup.POST("/api/auth/revoke-all", RevokeAllTokens)

	// Files - require authentication and MFA

	mfaProtectedGroup.GET("/api/files", ListFiles)
	mfaProtectedGroup.POST("/api/files/metadata/batch", GetFileMetadataBatch)
	mfaProtectedGroup.GET("/api/files/:fileId/meta", GetFileMeta)
	mfaProtectedGroup.PUT("/api/files/:fileId/tags", UpdateFileTags)
	mfaProtectedGroup.DELETE("/api/files/:fileId", DeleteFile)

	// Chunked downloads - require MFA
	mfaProtectedGroup.GET("/api/files/:fileId/chunks/:chunkIndex", DownloadFileChunk)

	// Chunked uploads - require MFA
	mfaProtectedGroup.POST("/api/uploads/init", CreateUploadSession)
	mfaProtectedGroup.POST("/api/uploads/:sessionId/chunks/:chunkNumber", UploadChunk)
	mfaProtectedGroup.POST("/api/uploads/:sessionId/complete", CompleteUpload)
	mfaProtectedGroup.GET("/api/uploads/:sessionId/status", GetUploadStatus)
	mfaProtectedGroup.DELETE("/api/uploads/:sessionId", CancelUpload)

	// File sharing - authenticated endpoints (require MFA)
	mfaProtectedGroup.GET("/api/files/:fileId/envelope", GetFileEnvelope) // Get file envelope for share creation
	mfaProtectedGroup.POST("/api/shares", CreateFileShare)                // Create anonymous share (file_id in body)
	mfaProtectedGroup.GET("/api/shares", ListShares)                      // List user's shares
	mfaProtectedGroup.POST("/api/shares/:id/revoke", RevokeShare)         // Revoke a share

	// Anonymous share API (no authentication). Page HTML is only at /shared/:id below.
	// Using /api/public/shares to avoid conflicts with authenticated /api/shares routes.
	publicShareGroup := Echo.Group("/api/public/shares")
	publicShareGroup.Use(ShareEnumerationMiddleware)                    // Entity-global enumeration protection FIRST
	publicShareGroup.Use(TimingProtectionMiddleware)                    // Timing floor wraps rate-limit and handler responses
	publicShareGroup.Use(ShareRateLimitMiddleware)                      // Per-share-ID rate limiting
	publicShareGroup.GET("/:id/envelope", GetShareEnvelope)             // Get share envelope for client-side decryption
	publicShareGroup.POST("/:id/ticket", IssueShareDownloadTicket)      // Exchange static download token for short-lived ticket
	publicShareGroup.GET("/:id/metadata", GetShareDownloadMetadata)     // Get metadata for shared file download
	publicShareGroup.GET("/:id/chunks/:chunkIndex", DownloadShareChunk) // Download chunk of shared file

	// Pretty share URL: serves shared.html for /shared/:id (no authentication).
	// Same enumeration / rate-limit / timing middleware as the public share API.
	Echo.GET("/shared/:id", ShareEnumerationMiddleware(TimingProtectionMiddleware(ShareRateLimitMiddleware(GetSharedFile))))

	// File export download - CLI Bearer session or browser session cookie
	// (CookieTokenMiddleware copies the cookie into the Authorization header).
	mfaProtectedGroup.GET("/api/files/:fileId/export", ExportFile)

	// Contact information - user endpoints.
	// These are intentionally NOT in mfaProtectedGroup (which inherits RequireApproved)
	// so that pending users can set their contact info while awaiting approval.
	// Stack: JWT + TokenRevocation + RequireFullJWT + RequireMFA (no RequireApproved).
	pendingAllowedGroup := Echo.Group("")
	pendingAllowedGroup.Use(auth.JWTMiddleware())
	pendingAllowedGroup.Use(auth.TokenRevocationMiddleware(database.DB))
	pendingAllowedGroup.Use(SessionLifetimeMiddleware(database.DB))
	pendingAllowedGroup.Use(MarkedSessionMiddleware)
	pendingAllowedGroup.Use(auth.RequireFullJWT)
	pendingAllowedGroup.Use(RequireMFA)
	pendingAllowedGroup.GET("/api/user/contact-info", GetContactInfo)
	pendingAllowedGroup.PUT("/api/user/contact-info", PutContactInfo)
	pendingAllowedGroup.DELETE("/api/user/contact-info", DeleteContactInfo)
	pendingAllowedGroup.GET("/api/auth/crypto-metadata", GetAccountCryptoMetadata)

	// Current user identity - used by browser clients to get username/role
	// since the full JWT is HttpOnly and not readable by JavaScript.
	mfaProtectedGroup.GET("/api/auth/me", GetCurrentUser)

	// Credits system - user endpoints (require MFA)
	mfaProtectedGroup.GET("/api/credits", GetUserCredits)

	// Payments integration - user endpoints
	mfaProtectedGroup.POST("/api/billing/invoice", CreateInvoiceHandler)
	mfaProtectedGroup.GET("/api/billing/invoice/:invoice_id", GetInvoiceStatusHandler)

	// Subscriptions (Subscription Bridge consumer)
	mfaProtectedGroup.GET("/api/subscriptions/plans", ListSubscriptionPlansHandler)
	mfaProtectedGroup.GET("/api/subscriptions/me", GetMySubscriptionHandler)
	mfaProtectedGroup.POST("/api/subscriptions/checkout", CreateSubscriptionCheckoutHandler)
	mfaProtectedGroup.POST("/api/subscriptions/portal", CreateSubscriptionPortalHandler)

	// Webhook endpoints (public, unauthenticated)
	Echo.POST("/api/webhooks/subscription-bridge", SubscriptionBridgeWebhookHandler)
	Echo.POST("/api/webhooks/bitcart", BitcartWebhookHandler)

	// Admin API endpoints - structured for future expansion.
	// Stack: JWTMiddleware (validates aud=arkfile-api, rejects temp tokens at signature/audience)
	//      + RequireFullJWT (defense in depth: rejects requires_mfa=true)
	//      + RequireMFA (asserts the user has MFA enrolled)
	//      + AdminMiddleware (loopback gate, rate limit, admin-flag check, audit log).
	adminGroup := Echo.Group("/api/admin")
	adminGroup.Use(auth.JWTMiddleware())
	adminGroup.Use(auth.TokenRevocationMiddleware(database.DB))
	adminGroup.Use(SessionLifetimeMiddleware(database.DB))
	adminGroup.Use(DirectLocalMiddleware)
	adminGroup.Use(auth.RequireFullJWT)
	adminGroup.Use(RequireMFA)
	adminGroup.Use(AdminMiddleware)

	// Credits system - admin endpoints (require admin privileges).
	// Read-only views; positive admin-initiated balance changes go through the
	// /api/admin/billing/gift endpoint (typed transaction = 'gift'), and negative
	// changes are produced exclusively by the daily storage settlement sweep.
	adminGroup.GET("/credits", AdminGetAllCredits)
	adminGroup.GET("/credits/:username", AdminGetUserCredits)

	// User management - admin endpoints
	adminGroup.GET("/users", ListUsers)
	adminGroup.GET("/sessions", AdminListSessions)
	adminGroup.POST("/users/:username/approve", ApproveUser)
	adminGroup.GET("/users/:username/status", AdminGetUserStatus)
	adminGroup.PUT("/users/:username/storage", UpdateUserStorageLimit)
	adminGroup.POST("/users/:username/revoke", AdminRevokeUser)
	adminGroup.DELETE("/users/:username", DeleteUser)
	adminGroup.PUT("/users/:username", UpdateUser)
	adminGroup.POST("/users/:username/force-logout", AdminForceLogout)
	adminGroup.POST("/users/:username/reset-mfa", AdminResetUserMFA)
	adminGroup.GET("/users/:username/mfa-credentials", AdminListUserMFACredentials)

	// OPAQUE credential rotation: flag account(s) for one-time re-registration.
	// The all-users route is registered before the parameterized route so it is
	// not shadowed by :username.
	adminGroup.POST("/users/flag-reregistration-all", AdminFlagAllUsersReregistration)
	adminGroup.POST("/users/:username/flag-reregistration", AdminFlagUserReregistration)

	// Admin inspection of user files and shares
	adminGroup.GET("/users/:username/files", AdminListUserFiles)
	adminGroup.GET("/users/:username/shares", AdminListUserShares)

	// Contact information - admin endpoints (view any user's contact info)
	adminGroup.GET("/users/:username/contact-info", AdminGetContactInfo)

	// Admin file/share management
	adminGroup.DELETE("/files/:fileId", AdminDeleteFile)
	adminGroup.POST("/shares/:shareId/revoke", AdminRevokeShare)

	// File export - admin endpoints (for disaster recovery)
	adminGroup.GET("/files/:fileId/export", AdminExportFile)

	// System monitoring - admin endpoints
	adminGroup.GET("/system/status", AdminSystemStatus)
	adminGroup.GET("/system/health", AdminSystemHealth)
	adminGroup.GET("/system/approval-policy", AdminGetApprovalPolicy)
	adminGroup.POST("/system/approval-policy", AdminSetApprovalPolicy)
	adminGroup.POST("/system/prepare-user-secret-master-rotation", AdminPrepareUserSecretMasterRotation)
	adminGroup.POST("/system/prepare-envelope-master-rotation", AdminPrepareEnvelopeMasterRotation)
	adminGroup.POST("/system/rotate-jwt-keys", AdminRotateJWTKeys)
	adminGroup.POST("/system/retire-jwt-key-version", AdminRetireJWTKeyVersion)
	adminGroup.POST("/system/rotate-opaque-keys", AdminRotateOpaqueKeys)
	adminGroup.POST("/system/replace-opaque-keys", AdminReplaceOpaqueKeys)
	adminGroup.GET("/security/events", AdminSecurityEvents)

	// Storage management - admin endpoints (multi-backend)
	adminGroup.GET("/storage/status", AdminStorageStatus)
	adminGroup.GET("/storage/sync-status", AdminSyncStatus)
	adminGroup.POST("/storage/copy-all", AdminCopyAll)
	adminGroup.POST("/storage/copy-user-files", AdminCopyUserFiles)
	adminGroup.POST("/storage/copy-file", AdminCopyFile)
	adminGroup.GET("/storage/tasks", AdminListTasks)
	adminGroup.POST("/storage/cancel-all-tasks", AdminCancelAllTasks)
	adminGroup.GET("/storage/task/:taskId", AdminTaskStatus)
	adminGroup.POST("/storage/cancel-task/:taskId", AdminCancelTask)
	adminGroup.POST("/storage/set-primary", AdminSetPrimary)
	adminGroup.POST("/storage/set-secondary", AdminSetSecondary)
	adminGroup.POST("/storage/set-tertiary", AdminSetTertiary)
	adminGroup.POST("/storage/swap-providers", AdminSwapProviders)
	adminGroup.POST("/storage/verify-storage", AdminVerifyStorage)
	adminGroup.POST("/storage/set-cost", AdminSetCost)
	adminGroup.POST("/storage/verify-all", AdminVerifyAll)
	adminGroup.GET("/alerts/summary", AdminAlertsSummary)

	// Billing - admin endpoints (storage credits / usage metering).
	// See handlers/admin_billing.go for the handler implementations.
	adminGroup.GET("/billing/price", AdminGetBillingPrice)
	adminGroup.POST("/billing/set-price", AdminSetBillingPrice)
	adminGroup.GET("/billing/sweep-summary", AdminGetBillingSweepSummary)
	adminGroup.GET("/billing/overdrawn", AdminGetBillingOverdrawn)
	adminGroup.POST("/billing/gift", AdminBillingGift)

	// Payments integration - admin endpoints
	adminGroup.GET("/payments/invoice/:invoice_id", AdminGetInvoiceHandler)
	adminGroup.GET("/payments/invoices", AdminListInvoicesHandler)
	adminGroup.POST("/payments/invoice/:invoice_id/sync", AdminSyncInvoiceHandler)
	adminGroup.POST("/payments/reconcile", AdminReconcilePaymentsHandler)
	adminGroup.GET("/payments/provider-check", AdminCheckPaymentsProviderHandler)

	// Subscriptions - admin endpoints
	adminGroup.GET("/subscriptions/plans", AdminListSubscriptionPlansHandler)
	adminGroup.POST("/subscriptions/plans", AdminUpsertSubscriptionPlanHandler)
	adminGroup.GET("/subscriptions/users/:username", AdminGetUserSubscriptionHandler)
	adminGroup.POST("/subscriptions/users/:username/grant-gift-subscription", AdminGrantGiftSubscriptionHandler)
	adminGroup.POST("/subscriptions/users/:username/cancel-gift-subscription", AdminCancelGiftSubscriptionHandler)
	adminGroup.POST("/subscriptions/users/:username/sync", AdminSyncUserSubscriptionHandler)
	adminGroup.POST("/subscriptions/reconcile", AdminReconcileSubscriptionsHandler)

	// Development/Testing admin endpoints (gated by ADMIN_DEV_TEST_API_ENABLED)
	// SECURITY: These endpoints are ONLY for development and testing
	if isDevTestAdminAPIEnabled() {
		mfaProtectedGroup.POST("/api/dev-test/sessions/shift-self", ShiftOwnSessionClocks)
		mfaProtectedGroup.POST("/api/dev-test/shares/expire-self", ExpireOwnShare)

		// Same stack as adminGroup; dev-test endpoints must not skip any layer.
		devTestAdminGroup := Echo.Group("/api/admin/dev-test")
		devTestAdminGroup.Use(auth.JWTMiddleware())
		devTestAdminGroup.Use(auth.TokenRevocationMiddleware(database.DB))
		devTestAdminGroup.Use(SessionLifetimeMiddleware(database.DB))
		devTestAdminGroup.Use(DirectLocalMiddleware)
		devTestAdminGroup.Use(auth.RequireFullJWT)
		devTestAdminGroup.Use(RequireMFA)
		devTestAdminGroup.Use(AdminMiddleware)
		devTestAdminGroup.POST("/users/cleanup", AdminCleanupTestUser)

		// Billing tick-now: forces an immediate tick (and optional sweep).
		// Lives under /dev-test so it is physically not registered as a
		// route in production-flavored deployments. Used by the e2e billing
		// test in scripts/testing/e2e-test.sh.
		devTestAdminGroup.POST("/billing/tick-now", AdminBillingTickNow)

		// Registration throttle reset: clears the registration_attempts table
		// so the e2e throttle-interaction test can run from a known state and
		// so it does not leave the test host's entityID in a multi-hour
		// cooldown that would block manual testing afterward. Dev/test only.
		devTestAdminGroup.POST("/registration-throttle/reset", AdminResetRegistrationThrottle)
		devTestAdminGroup.POST("/flood-guard/reset", AdminResetFloodGuard)
		devTestAdminGroup.POST("/sessions/shift", AdminShiftSessionClocks)
		devTestAdminGroup.POST("/totp-replay/reset", AdminResetTOTPReplay)
		devTestAdminGroup.POST("/shares/expire", AdminExpireShare)
		devTestAdminGroup.POST("/share-enumeration/reset", AdminResetShareEnumeration)
	}
}

// isDevTestAdminAPIEnabled checks if development/testing admin API endpoints should be enabled
// SECURITY: This MUST return false in production environments
func isDevTestAdminAPIEnabled() bool {
	// Check environment variable
	enabled := strings.ToLower(os.Getenv("ADMIN_DEV_TEST_API_ENABLED"))
	if enabled == "true" || enabled == "1" || enabled == "yes" {
		return true
	}

	// Default to false for security
	return false
}
