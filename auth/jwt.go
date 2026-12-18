package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/arkfile/Arkfile/logging"
	"github.com/arkfile/Arkfile/utils"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	echojwt "github.com/labstack/echo-jwt/v4"
	"github.com/labstack/echo/v4"
)

// JWT audience constants. These are checked at the validator (ParseTokenFunc)
// in addition to the per-tier signing-key separation.
const (
	AudienceMFA            = "arkfile-mfa"
	AudienceAPI            = "arkfile-api"
	AudienceReset          = "arkfile-mfa-reset"
	AudienceReregistration = "arkfile-reregistration"
	Issuer                 = "arkfile-auth"
	// LoginKindAdmin matches models.LoginKindAdmin. A temp-tier token carries it
	// so the mark cannot be added by the client.
	LoginKindAdmin = "admin"
	// AdminSessionLimit is the absolute cap for a marked admin login.
	AdminSessionLimit = 60 * time.Minute
)

// Echo is the Echo group with authentication middleware applied
var Echo *echo.Group

type Claims struct {
	Username    string `json:"username"`
	RequiresMFA bool   `json:"requires_mfa,omitempty"`
	FamilyID    string `json:"family_id,omitempty"`
	LoginKind   string `json:"login_kind,omitempty"`
	// IssuedAtMicros is the issue time in Unix microseconds. The standard iat
	// claim has whole-second precision, which cannot order a token against a
	// user-wide revocation written earlier in the same second.
	IssuedAtMicros int64 `json:"iat_us,omitempty"`
	jwt.RegisteredClaims
}

// IssuedAtTime returns the most precise issue time the token carries. The
// microsecond claim is used only when it falls in the same second as iat.
func (c *Claims) IssuedAtTime() (time.Time, bool) {
	if c.IssuedAt == nil {
		return time.Time{}, false
	}
	if c.IssuedAtMicros > 0 {
		precise := time.UnixMicro(c.IssuedAtMicros)
		if precise.Unix() == c.IssuedAt.Unix() {
			return precise, true
		}
	}
	return c.IssuedAt.Time, true
}

// GenerateRefreshToken creates a cryptographically secure random string to be used as a refresh token.
// It aims for approximately 256 bits of entropy.
func GenerateRefreshToken() (string, error) {
	b := make([]byte, 32) // 32 bytes = 256 bits
	_, err := rand.Read(b)
	if err != nil {
		return "", err
	}
	return base64.URLEncoding.EncodeToString(b), nil
}

// HashToken generates a SHA-256 hash of a token string.
// The raw token should not be stored; only its hash.
func HashToken(token string) (string, error) {
	hasher := sha256.New()
	_, err := hasher.Write([]byte(token))
	if err != nil { // Should be practically impossible for sha256.Write to error with non-nil hasher
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// GenerateTemporaryMFAToken creates a temporary JWT token that requires MFA completion.
// Signed with the temp-tier key; carries aud=arkfile-mfa and requires_mfa=true.
// Only valid at /api/mfa/{setup,verify,auth} via MFAJWTMiddleware.
func GenerateTemporaryMFAToken(username string) (string, time.Time, error) {
	return GenerateTemporaryMFATokenForLogin(username, "")
}

func GenerateTemporaryMFATokenForLogin(username, loginKind string) (string, time.Time, error) {
	tokenID := uuid.New().String()
	now := time.Now()
	expirationTime := now.Add(20 * time.Minute)

	claims := &Claims{
		Username:       username,
		RequiresMFA:    true,
		LoginKind:      loginKind,
		IssuedAtMicros: now.UnixMicro(),
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expirationTime),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			Issuer:    Issuer,
			Audience:  []string{AudienceMFA},
			ID:        tokenID,
		},
	}

	token := jwt.NewWithClaims(GetJWTTempSigningMethod(), claims)
	tokenString, err := token.SignedString(GetJWTTempPrivateKey())
	return tokenString, expirationTime, err
}

// GenerateTemporaryResetToken creates a short-lived reset-authorized temporary JWT token.
// Signed with the temp-tier key; carries aud=arkfile-mfa-reset.
func GenerateTemporaryResetToken(username string) (string, time.Time, error) {
	return GenerateTemporaryResetTokenForLogin(username, "")
}

func GenerateTemporaryResetTokenForLogin(username, loginKind string) (string, time.Time, error) {
	tokenID := uuid.New().String()
	now := time.Now()
	expirationTime := now.Add(15 * time.Minute)

	claims := &Claims{
		Username:       username,
		RequiresMFA:    true,
		LoginKind:      loginKind,
		IssuedAtMicros: now.UnixMicro(),
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expirationTime),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			Issuer:    Issuer,
			Audience:  []string{AudienceReset},
			ID:        tokenID,
		},
	}

	token := jwt.NewWithClaims(GetJWTTempSigningMethod(), claims)
	tokenString, err := token.SignedString(GetJWTTempPrivateKey())
	return tokenString, expirationTime, err
}

// GenerateReregistrationToken creates a short-lived handoff token that authorizes
// only the OPAQUE re-registration ceremony for the named user. Signed with the
// temp-tier key; carries aud=arkfile-reregistration. Issued when a login lands on
// an account an operator has flagged for OPAQUE credential rotation.
func GenerateReregistrationToken(username string) (string, time.Time, error) {
	return GenerateReregistrationTokenForLogin(username, "")
}

func GenerateReregistrationTokenForLogin(username, loginKind string) (string, time.Time, error) {
	tokenID := uuid.New().String()
	now := time.Now()
	expirationTime := now.Add(15 * time.Minute)

	claims := &Claims{
		Username:       username,
		RequiresMFA:    true,
		LoginKind:      loginKind,
		IssuedAtMicros: now.UnixMicro(),
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expirationTime),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			Issuer:    Issuer,
			Audience:  []string{AudienceReregistration},
			ID:        tokenID,
		},
	}

	token := jwt.NewWithClaims(GetJWTTempSigningMethod(), claims)
	tokenString, err := token.SignedString(GetJWTTempPrivateKey())
	return tokenString, expirationTime, err
}

// GenerateFullAccessToken creates a full access JWT token after MFA validation.
// Signed with the full-tier key; carries aud=arkfile-api and requires_mfa=false.
// Valid at every JWTMiddleware-protected route.
func GenerateFullAccessToken(username, familyID, loginKind string) (string, time.Time, error) {
	return GenerateFullAccessTokenForSession(username, familyID, loginKind, time.Time{})
}

func GenerateFullAccessTokenForSession(username, familyID, loginKind string, sessionStartedAt time.Time) (string, time.Time, error) {
	tokenID := uuid.New().String()
	now := time.Now()
	expirationTime := now.Add(utils.GetJWTTokenLifetime())
	if loginKind == LoginKindAdmin {
		mark := now.Add(AdminSessionLimit)
		if !sessionStartedAt.IsZero() {
			mark = sessionStartedAt.Add(AdminSessionLimit)
		}
		if expirationTime.After(mark) {
			expirationTime = mark
		}
		if !expirationTime.After(now) {
			expirationTime = now.Add(time.Second)
		}
	}

	claims := &Claims{
		Username:       username,
		RequiresMFA:    false,
		FamilyID:       familyID,
		LoginKind:      loginKind,
		IssuedAtMicros: now.UnixMicro(),
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expirationTime),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			Issuer:    Issuer,
			Audience:  []string{AudienceAPI},
			ID:        tokenID,
		},
	}

	token := jwt.NewWithClaims(GetJWTFullSigningMethod(), claims)
	tokenString, err := token.SignedString(GetJWTFullPrivateKey())
	return tokenString, expirationTime, err
}

// parseTokenWithAudience builds a ParseTokenFunc that validates the JWT
// signature against any currently accepted verification key for the tier AND
// enforces the expected audience claim. The key set is resolved per request
// via keysGetter so that a rotation (which adds a new active key and keeps the
// previous one for the overlap window) takes effect without re-wiring the
// middleware. Either failure mode produces a generic 401; the caller cannot
// distinguish "wrong signature" from "wrong audience" by error shape.
func parseTokenWithAudience(keysGetter func() []JWTVerificationKey, expectedAudience string) func(c echo.Context, auth string) (interface{}, error) {
	return func(_ echo.Context, tokenString string) (interface{}, error) {
		token, err := parseJWTAnyKey(
			tokenString,
			keysGetter(),
			jwt.WithAudience(expectedAudience),
			jwt.WithIssuer(Issuer),
			jwt.WithExpirationRequired(),
		)
		if err != nil {
			return nil, err
		}
		if !token.Valid {
			return nil, fmt.Errorf("invalid token")
		}
		return token, nil
	}
}

func validMethodsForKeys(keys []JWTVerificationKey) []string {
	methods := make([]string, 0, len(keys))
	for _, k := range keys {
		alg := k.Method.Alg()
		if !slices.Contains(methods, alg) {
			methods = append(methods, alg)
		}
	}
	return methods
}

// parseJWTAnyKey attempts to parse and validate the token against each
// provided verification key, returning on the first success. Only signing
// algorithms present in keys are accepted, and each candidate key only
// verifies tokens declaring its matching algorithm.
func parseJWTAnyKey(tokenString string, keys []JWTVerificationKey, opts ...jwt.ParserOption) (*jwt.Token, error) {
	if len(keys) == 0 {
		return nil, fmt.Errorf("no JWT verification keys available")
	}
	parserOpts := make([]jwt.ParserOption, 0, len(opts)+1)
	parserOpts = append(parserOpts, jwt.WithValidMethods(validMethodsForKeys(keys)))
	parserOpts = append(parserOpts, opts...)
	parser := jwt.NewParser(parserOpts...)

	var lastErr error
	for _, k := range keys {
		candidate := k
		token, err := parser.ParseWithClaims(tokenString, &Claims{}, func(t *jwt.Token) (interface{}, error) {
			if t.Method.Alg() != candidate.Method.Alg() {
				return nil, jwt.ErrSignatureInvalid
			}
			return candidate.Key, nil
		})
		if err == nil && token.Valid {
			return token, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("invalid token")
	}
	return nil, lastErr
}

// JWTMiddleware validates full-access tokens (aud=arkfile-api). It verifies
// the signature against the full-tier public key and enforces audience and
// issuer at the parser layer. A temp-tier token (signed with the temp key,
// aud=arkfile-mfa) fails here in two ways: wrong signing key AND wrong
// audience. Either is enough; both is defense in depth.
func JWTMiddleware() echo.MiddlewareFunc {
	config := echojwt.Config{
		NewClaimsFunc: func(c echo.Context) jwt.Claims {
			return new(Claims)
		},
		ParseTokenFunc: parseTokenWithAudience(GetJWTFullVerificationKeys, AudienceAPI),
		ErrorHandler: func(c echo.Context, err error) error {
			return echo.NewHTTPError(http.StatusUnauthorized, "Unauthorized")
		},
	}
	return withEntityUsername(echojwt.WithConfig(config))
}

// withEntityUsername copies the authenticated username onto the request so
// rate limiting can key on the account without inspecting the JWT dump.
func withEntityUsername(inner echo.MiddlewareFunc) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return inner(func(c echo.Context) error {
			if username := GetUsernameFromToken(c); username != "" {
				c.Set(logging.ContextUsernameKey, username)
			}
			return next(c)
		})
	}
}

// stripBearerPrefix returns the JWT string from an Authorization header value.
func stripBearerPrefix(auth string) string {
	auth = strings.TrimSpace(auth)
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return auth
}

// ResetJWTMiddleware validates reset-authorized temporary tokens (aud=arkfile-mfa-reset).
// Used by /api/mfa/reset after backup-code recovery (path B).
func ResetJWTMiddleware() echo.MiddlewareFunc {
	config := echojwt.Config{
		NewClaimsFunc: func(c echo.Context) jwt.Claims {
			return new(Claims)
		},
		ParseTokenFunc: parseTokenWithAudience(GetJWTTempVerificationKeys, AudienceReset),
		ErrorHandler: func(c echo.Context, err error) error {
			return echo.NewHTTPError(http.StatusUnauthorized, "Unauthorized")
		},
	}
	return withEntityUsername(echojwt.WithConfig(config))
}

// ReregistrationJWTMiddleware validates the OPAQUE re-registration handoff token
// (aud=arkfile-reregistration). Used only by the re-registration ceremony
// endpoints. A missing, expired, or wrong-audience token yields a 401 that the
// ceremony handler maps to the reregistration_token_invalid contract code.
func ReregistrationJWTMiddleware() echo.MiddlewareFunc {
	config := echojwt.Config{
		NewClaimsFunc: func(c echo.Context) jwt.Claims {
			return new(Claims)
		},
		ParseTokenFunc: parseTokenWithAudience(GetJWTTempVerificationKeys, AudienceReregistration),
		ErrorHandler: func(c echo.Context, err error) error {
			return echo.NewHTTPError(http.StatusUnauthorized, "Unauthorized")
		},
	}
	return withEntityUsername(echojwt.WithConfig(config))
}

// MFAResetJWTMiddleware accepts either a full-tier token (aud=arkfile-api,
// requires_mfa=false) for self-service reset with a backup code, or a
// reset-tier token (aud=arkfile-mfa-reset) issued by recover-with-backup-code.
func MFAResetJWTMiddleware() echo.MiddlewareFunc {
	config := echojwt.Config{
		NewClaimsFunc: func(c echo.Context) jwt.Claims {
			return new(Claims)
		},
		ParseTokenFunc: func(_ echo.Context, auth string) (interface{}, error) {
			tokenString := stripBearerPrefix(auth)

			if fullToken, err := parseJWTAnyKey(
				tokenString,
				GetJWTFullVerificationKeys(),
				jwt.WithIssuer(Issuer),
				jwt.WithExpirationRequired(),
			); err == nil && fullToken.Valid {
				claims, ok := fullToken.Claims.(*Claims)
				if ok && !claims.RequiresMFA && slices.Contains(claims.Audience, AudienceAPI) {
					return fullToken, nil
				}
			}

			if resetToken, err := parseJWTAnyKey(
				tokenString,
				GetJWTTempVerificationKeys(),
				jwt.WithAudience(AudienceReset),
				jwt.WithIssuer(Issuer),
				jwt.WithExpirationRequired(),
			); err == nil && resetToken.Valid {
				return resetToken, nil
			}

			return nil, fmt.Errorf("invalid token")
		},
		ErrorHandler: func(c echo.Context, err error) error {
			return echo.NewHTTPError(http.StatusUnauthorized, "Unauthorized")
		},
	}
	return withEntityUsername(echojwt.WithConfig(config))
}

// MFAVerifyJWTMiddleware accepts the MFA handoff token used during enrollment
// and a full session token used when adding TOTP as a second factor.
func MFAVerifyJWTMiddleware() echo.MiddlewareFunc {
	config := echojwt.Config{
		NewClaimsFunc: func(c echo.Context) jwt.Claims {
			return new(Claims)
		},
		ParseTokenFunc: func(_ echo.Context, auth string) (interface{}, error) {
			tokenString := stripBearerPrefix(auth)
			if mfaToken, err := parseJWTAnyKey(
				tokenString,
				GetJWTTempVerificationKeys(),
				jwt.WithAudience(AudienceMFA),
				jwt.WithIssuer(Issuer),
				jwt.WithExpirationRequired(),
			); err == nil && mfaToken.Valid {
				return mfaToken, nil
			}
			fullToken, err := parseJWTAnyKey(
				tokenString,
				GetJWTFullVerificationKeys(),
				jwt.WithIssuer(Issuer),
				jwt.WithExpirationRequired(),
			)
			if err != nil || !fullToken.Valid {
				return nil, fmt.Errorf("invalid token")
			}
			claims, ok := fullToken.Claims.(*Claims)
			if !ok || claims.RequiresMFA || !slices.Contains(claims.Audience, AudienceAPI) {
				return nil, fmt.Errorf("invalid token")
			}
			return fullToken, nil
		},
		ErrorHandler: func(c echo.Context, err error) error {
			return echo.NewHTTPError(http.StatusUnauthorized, "Unauthorized")
		},
	}
	return withEntityUsername(echojwt.WithConfig(config))
}

// MFAJWTMiddleware validates temporary MFA-handoff tokens (aud=arkfile-mfa).
// Used only by /api/mfa/{setup,verify,auth,recover-with-backup-code}. A full-tier
// token fails the signing-key check AND the audience check.
func MFAJWTMiddleware() echo.MiddlewareFunc {
	config := echojwt.Config{
		NewClaimsFunc: func(c echo.Context) jwt.Claims {
			return new(Claims)
		},
		ParseTokenFunc: parseTokenWithAudience(GetJWTTempVerificationKeys, AudienceMFA),
		ErrorHandler: func(c echo.Context, err error) error {
			return echo.NewHTTPError(http.StatusUnauthorized, "Unauthorized")
		},
	}
	return withEntityUsername(echojwt.WithConfig(config))
}

// RequireFullJWT is defense-in-depth: even though JWTMiddleware enforces the
// aud=arkfile-api audience, this middleware also asserts requires_mfa=false
// and re-verifies the audience claim. Protects against a future regression
// that loosens the validator's audience enforcement.
//
// Wired onto every protected group: mfaProtectedGroup, pendingAllowedGroup,
// adminGroup, and devTestAdminGroup.
func RequireFullJWT(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		userToken, ok := c.Get("user").(*jwt.Token)
		if !ok || userToken == nil {
			return echo.NewHTTPError(http.StatusUnauthorized, "Unauthorized")
		}
		claims, ok := userToken.Claims.(*Claims)
		if !ok {
			return echo.NewHTTPError(http.StatusUnauthorized, "Unauthorized")
		}
		if claims.RequiresMFA {
			return echo.NewHTTPError(http.StatusForbidden, "Full authentication required")
		}
		if !slices.Contains(claims.Audience, AudienceAPI) {
			return echo.NewHTTPError(http.StatusForbidden, "Token audience does not permit this route")
		}
		return next(c)
	}
}

func GetUsernameFromToken(c echo.Context) string {
	user, ok := c.Get("user").(*jwt.Token)
	if !ok || user == nil {
		return ""
	}
	claims, ok := user.Claims.(*Claims)
	if !ok {
		return ""
	}
	return claims.Username
}

// RequiresMFAFromToken returns whether the token in the request context
// carries the requires_mfa=true flag. Safe against missing/malformed
// context entries: returns false rather than panicking.
func RequiresMFAFromToken(c echo.Context) bool {
	user, ok := c.Get("user").(*jwt.Token)
	if !ok || user == nil {
		return false
	}
	claims, ok := user.Claims.(*Claims)
	if !ok {
		return false
	}
	return claims.RequiresMFA
}

// GetClaimsFromContext returns parsed claims from context or nil
func GetClaimsFromContext(c echo.Context) (*Claims, bool) {
	user, ok := c.Get("user").(*jwt.Token)
	if !ok || user == nil {
		return nil, false
	}
	claims, ok := user.Claims.(*Claims)
	return claims, ok
}
