package auth

import (
	"encoding/binary"
	"math"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/arkfile/Arkfile/config"
)

// TestOpaqueServerID verifies the single source of truth for the OPAQUE server
// identity (idS). All OPAQUE participants (server, browser, CLI) must agree on
// this value, so the default and configured-override behavior are guarded here.
func TestOpaqueServerID(t *testing.T) {
	// Minimal storage env so config.LoadConfig() passes validation, since
	// OpaqueServerID() loads config to read Server.Domain.
	baseEnv := map[string]string{
		"STORAGE_PROVIDER_1":   "generic-s3",
		"STORAGE_1_ENDPOINT":   "http://localhost:9332",
		"STORAGE_1_ACCESS_KEY": "test",
		"STORAGE_1_SECRET_KEY": "test",
		"STORAGE_1_BUCKET":     "test",
	}

	cases := []struct {
		name        string
		domainValue string // "" means unset
		want        string
	}{
		{name: "unset falls back to default", domainValue: "", want: DefaultOpaqueServerID},
		{name: "configured FQDN is used", domainValue: "test.arkfile.net", want: "test.arkfile.net"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config.ResetConfigForTest()

			keys := []string{"ARKFILE_DOMAIN"}
			for k := range baseEnv {
				keys = append(keys, k)
			}
			originalEnv := make(map[string]string)
			for _, k := range keys {
				originalEnv[k] = os.Getenv(k)
			}
			defer func() {
				for _, k := range keys {
					if originalEnv[k] == "" {
						os.Unsetenv(k)
					} else {
						os.Setenv(k, originalEnv[k])
					}
				}
				config.ResetConfigForTest()
			}()

			for k, v := range baseEnv {
				os.Setenv(k, v)
			}
			if tc.domainValue == "" {
				os.Unsetenv("ARKFILE_DOMAIN")
			} else {
				os.Setenv("ARKFILE_DOMAIN", tc.domainValue)
			}

			assert.Equal(t, tc.want, OpaqueServerID())
		})
	}
}

func TestSodiumInitializedAtPackageInit(t *testing.T) {
	// sodium_init returns 1 when already initialized by auth.init(), never -1.
	assert.Equal(t, 1, sodiumInitStatus())
}

func TestOpaqueConstantsMatchCHeaders(t *testing.T) {
	got := queryCOpaqueConstants()
	assert.Equal(t, OPAQUE_USER_RECORD_LEN, got.UserRecordLen, "OPAQUE_USER_RECORD_LEN drifted from opaque.h")
	assert.Equal(t, OPAQUE_SHARED_SECRETBYTES, got.SharedSecretLen, "OPAQUE_SHARED_SECRETBYTES drifted from opaque.h")
	assert.Equal(t, OPAQUE_EXPORT_KEY_LEN, got.ExportKeyLen, "OPAQUE_EXPORT_KEY_LEN drifted from crypto_hash_sha512_BYTES")
	assert.Equal(t, OPAQUE_AUTH_U_LEN, got.AuthULen, "OPAQUE_AUTH_U_LEN drifted from crypto_auth_hmacsha512_BYTES")
	assert.Equal(t, OPAQUE_REGISTRATION_RECORD_LEN, got.RegistrationRecordLen, "OPAQUE_REGISTRATION_RECORD_LEN drifted from opaque.h")
	assert.Equal(t, OPAQUE_USER_SESSION_PUBLIC_LEN, got.UserSessionPublicLen, "OPAQUE_USER_SESSION_PUBLIC_LEN drifted from opaque.h")
	assert.Equal(t, OPAQUE_USER_SESSION_SECRET_LEN, got.UserSessionSecretLen, "OPAQUE_USER_SESSION_SECRET_LEN drifted from opaque.h")
	assert.Equal(t, OPAQUE_SERVER_SESSION_LEN, got.ServerSessionLen, "OPAQUE_SERVER_SESSION_LEN drifted from opaque.h")
	assert.Equal(t, OPAQUE_REGISTER_USER_SEC_LEN, got.RegisterUserSecLen, "OPAQUE_REGISTER_USER_SEC_LEN drifted from opaque.h")
	assert.Equal(t, OPAQUE_REGISTER_REQUEST_LEN, got.RegisterRequestLen, "OPAQUE_REGISTER_REQUEST_LEN drifted from crypto_core_ristretto255_BYTES")
	assert.Equal(t, OPAQUE_REGISTER_PUBLIC_LEN, got.RegisterPublicLen, "OPAQUE_REGISTER_PUBLIC_LEN drifted from opaque.h")
	assert.Equal(t, OPAQUE_REGISTER_SECRET_LEN, got.RegisterSecretLen, "OPAQUE_REGISTER_SECRET_LEN drifted from opaque.h")
	assert.Equal(t, OPAQUE_SERVER_PRIVATE_KEY_LEN, got.ServerPrivateKeyLen, "OPAQUE_SERVER_PRIVATE_KEY_LEN drifted from crypto_scalarmult_SCALARBYTES")
}

func TestOpaqueBoundaryRejectsMalformedAndMutatedLengths(t *testing.T) {
	ResetOpaqueServerKeysForTest()
	require.NoError(t, SetupServerKeys(nil))
	t.Cleanup(ResetOpaqueServerKeysForTest)

	const username = "opaque.boundary.user"
	serverID := OpaqueServerID()
	password := []byte("BoundaryCheckPassword-2026!")

	usrCtx, regReq, err := ClientCreateRegistrationRequest(password)
	require.NoError(t, err)
	regResp, regSec, err := CreateRegistrationResponse(regReq)
	require.NoError(t, err)
	regRec, _, err := ClientFinalizeRegistration(usrCtx, regResp, username, serverID)
	require.NoError(t, err)
	userRecord, err := StoreUserRecord(regSec, regRec)
	require.NoError(t, err)
	clientSec, credReq, err := ClientCreateCredentialRequest(password)
	require.NoError(t, err)
	credResp, _, err := CreateCredentialResponse(credReq, userRecord, username)
	require.NoError(t, err)

	// Mutating embedded pwdU_len inside usrCtx must fail closed before libopaque reads OOB.
	mutatedUsrCtxMax := append([]byte(nil), usrCtx...)
	binary.NativeEndian.PutUint16(mutatedUsrCtxMax[OPAQUE_REGISTER_USER_SEC_LEN-2:OPAQUE_REGISTER_USER_SEC_LEN], math.MaxUint16)
	_, _, err = ClientFinalizeRegistration(mutatedUsrCtxMax, regResp, username, serverID)
	require.Error(t, err)

	mutatedUsrCtxZero := append([]byte(nil), usrCtx...)
	binary.NativeEndian.PutUint16(mutatedUsrCtxZero[OPAQUE_REGISTER_USER_SEC_LEN-2:OPAQUE_REGISTER_USER_SEC_LEN], 0)
	_, _, err = ClientFinalizeRegistration(mutatedUsrCtxZero, regResp, username, serverID)
	require.Error(t, err)

	// Truncated or extended usrCtx with stale embedded pwdU_len must fail closed.
	_, _, err = ClientFinalizeRegistration(usrCtx[:len(usrCtx)-1], regResp, username, serverID)
	require.Error(t, err)
	_, _, err = ClientFinalizeRegistration(append(append([]byte(nil), usrCtx...), 0x00), regResp, username, serverID)
	require.Error(t, err)
	_, _, err = ClientFinalizeRegistration(usrCtx[:OPAQUE_REGISTER_USER_SEC_LEN], regResp, username, serverID)
	require.Error(t, err)

	// Mutating embedded pwdU_len inside client session secret (sec) must fail closed.
	mutatedSecMax := append([]byte(nil), clientSec...)
	binary.NativeEndian.PutUint16(mutatedSecMax[OPAQUE_USER_SESSION_SECRET_LEN-2:OPAQUE_USER_SESSION_SECRET_LEN], math.MaxUint16)
	_, _, _, err = ClientRecoverCredentials(mutatedSecMax, credResp, username, serverID)
	require.Error(t, err)

	mutatedSecZero := append([]byte(nil), clientSec...)
	binary.NativeEndian.PutUint16(mutatedSecZero[OPAQUE_USER_SESSION_SECRET_LEN-2:OPAQUE_USER_SESSION_SECRET_LEN], 0)
	_, _, _, err = ClientRecoverCredentials(mutatedSecZero, credResp, username, serverID)
	require.Error(t, err)

	_, _, _, err = ClientRecoverCredentials(clientSec[:len(clientSec)-1], credResp, username, serverID)
	require.Error(t, err)
	_, _, _, err = ClientRecoverCredentials(append(append([]byte(nil), clientSec...), 0x00), credResp, username, serverID)
	require.Error(t, err)

	// uint16 overflow and empty identifier guards.
	oversizeBytes := make([]byte, math.MaxUint16+1)
	oversizeStr := strings.Repeat("a", math.MaxUint16+1)
	_, _, err = ClientCreateRegistrationRequest(oversizeBytes)
	require.Error(t, err)
	_, _, err = ClientCreateCredentialRequest(oversizeBytes)
	require.Error(t, err)
	_, _, err = ClientFinalizeRegistration(usrCtx, regResp, "", serverID)
	require.Error(t, err)
	_, _, err = ClientFinalizeRegistration(usrCtx, regResp, oversizeStr, serverID)
	require.Error(t, err)
	_, _, err = ClientFinalizeRegistration(usrCtx, regResp, username, oversizeStr)
	require.Error(t, err)
	_, _, _, err = ClientRecoverCredentials(clientSec, credResp, "", serverID)
	require.Error(t, err)
	_, _, _, err = ClientRecoverCredentials(clientSec, credResp, oversizeStr, serverID)
	require.Error(t, err)
	_, _, err = CreateCredentialResponse(credReq, userRecord, "")
	require.Error(t, err)
	_, _, err = CreateCredentialResponse(credReq, userRecord, oversizeStr)
	require.Error(t, err)

	// Corrupted server private key length must fail closed before reaching libopaque.
	opaqueKeysMu.Lock()
	origKey := serverKeys.ServerPrivateKey
	serverKeys.ServerPrivateKey = []byte("short-key")
	opaqueKeysMu.Unlock()
	_, _, err = CreateRegistrationResponse(regReq)
	require.Error(t, err)
	opaqueKeysMu.Lock()
	serverKeys.ServerPrivateKey = origKey
	opaqueKeysMu.Unlock()
}

func TestOpaqueClientRoundTripAndExportKeyLength(t *testing.T) {
	ResetOpaqueServerKeysForTest()
	require.NoError(t, SetupServerKeys(nil))
	t.Cleanup(ResetOpaqueServerKeysForTest)

	const username = "opaque.client.user"
	serverID := OpaqueServerID()
	password := []byte("CorrectHorseBatteryStaple-2026!")

	usrCtx, regReq, err := ClientCreateRegistrationRequest(password)
	require.NoError(t, err)
	regResp, regSec, err := CreateRegistrationResponse(regReq)
	require.NoError(t, err)
	regRec, regExportKey, err := ClientFinalizeRegistration(usrCtx, regResp, username, serverID)
	require.NoError(t, err)
	require.Len(t, regExportKey, OPAQUE_EXPORT_KEY_LEN)

	userRecord, err := StoreUserRecord(regSec, regRec)
	require.NoError(t, err)

	// Successful login recovers the full 64-byte export key matching registration.
	clientSec, credReq, err := ClientCreateCredentialRequest(password)
	require.NoError(t, err)
	credResp, serverAuth, err := CreateCredentialResponse(credReq, userRecord, username)
	require.NoError(t, err)
	sk, clientAuth, loginExportKey, err := ClientRecoverCredentials(clientSec, credResp, username, serverID)
	require.NoError(t, err)
	require.Len(t, sk, OPAQUE_SHARED_SECRETBYTES)
	require.Len(t, clientAuth, OPAQUE_AUTH_U_LEN)
	require.Len(t, loginExportKey, OPAQUE_EXPORT_KEY_LEN)
	assert.Equal(t, regExportKey, loginExportKey)
	require.NoError(t, UserAuth(serverAuth, clientAuth))

	// Wrong password fails cleanly without corrupting heap across repeated attempts.
	wrongPassword := []byte("WrongPasswordForHeapCheck-2026!")
	for i := 0; i < 32; i++ {
		badSec, badReq, err := ClientCreateCredentialRequest(wrongPassword)
		require.NoError(t, err)
		badResp, _, err := CreateCredentialResponse(badReq, userRecord, username)
		require.NoError(t, err)
		_, _, _, err = ClientRecoverCredentials(badSec, badResp, username, serverID)
		require.Error(t, err)
	}
}
