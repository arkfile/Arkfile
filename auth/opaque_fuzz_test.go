package auth

import (
	"encoding/binary"
	"math"
	"testing"
)

type opaqueFuzzFixtures struct {
	userRecord []byte
	usrCtx     []byte
	validM     []byte
	validRpub  []byte
	validRsec  []byte
	validRrec  []byte
	validSec   []byte
	validPub   []byte
	validResp  []byte
	validAuthU []byte
}

func buildOpaqueFuzzFixtures(f *testing.F) opaqueFuzzFixtures {
	f.Helper()
	ResetOpaqueServerKeysForTest()
	if err := SetupServerKeys(nil); err != nil {
		f.Fatal(err)
	}
	f.Cleanup(ResetOpaqueServerKeysForTest)

	password := []byte("OpaqueFuzzPassword-2026!")
	const username = "opaque.fuzz.user"
	serverID := OpaqueServerID()

	usrCtx, m, err := ClientCreateRegistrationRequest(password)
	if err != nil {
		f.Fatal(err)
	}
	rpub, rsec, err := CreateRegistrationResponse(m)
	if err != nil {
		f.Fatal(err)
	}
	rrec, _, err := ClientFinalizeRegistration(usrCtx, rpub, username, serverID)
	if err != nil {
		f.Fatal(err)
	}
	record, err := StoreUserRecord(rsec, rrec)
	if err != nil {
		f.Fatal(err)
	}
	sec, pub, err := ClientCreateCredentialRequest(password)
	if err != nil {
		f.Fatal(err)
	}
	resp, authU, err := CreateCredentialResponse(pub, record, username)
	if err != nil {
		f.Fatal(err)
	}
	return opaqueFuzzFixtures{
		userRecord: record,
		usrCtx:     usrCtx,
		validM:     m,
		validRpub:  rpub,
		validRsec:  rsec,
		validRrec:  rrec,
		validSec:   sec,
		validPub:   pub,
		validResp:  resp,
		validAuthU: authU,
	}
}

func FuzzCreateRegistrationResponse(f *testing.F) {
	fx := buildOpaqueFuzzFixtures(f)
	f.Add(fx.validM)
	f.Add([]byte{})
	f.Add(make([]byte, OPAQUE_REGISTER_REQUEST_LEN))
	f.Add(fx.validM[:len(fx.validM)-1])
	oversize := make([]byte, len(fx.validM)+1)
	copy(oversize, fx.validM)
	f.Add(oversize)

	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 1<<20 {
			t.Skip()
		}
		_, _, _ = CreateRegistrationResponse(input)

		padded := make([]byte, OPAQUE_REGISTER_REQUEST_LEN)
		copy(padded, input)
		resp, secret, err := CreateRegistrationResponse(padded)
		if err == nil {
			if len(resp) != OPAQUE_REGISTER_PUBLIC_LEN || len(secret) != OPAQUE_REGISTER_SECRET_LEN {
				t.Fatal("CreateRegistrationResponse succeeded with unexpected buffer lengths")
			}
		}
	})
}

func FuzzStoreUserRecord(f *testing.F) {
	fx := buildOpaqueFuzzFixtures(f)
	f.Add(fx.validRsec, fx.validRrec)
	f.Add([]byte{}, []byte{})
	f.Add(fx.validRsec[:len(fx.validRsec)-1], fx.validRrec)
	f.Add(fx.validRsec, fx.validRrec[:len(fx.validRrec)-1])

	f.Fuzz(func(t *testing.T, rsecInput, rrecInput []byte) {
		if len(rsecInput) > 1<<16 || len(rrecInput) > 1<<16 {
			t.Skip()
		}
		_, _ = StoreUserRecord(rsecInput, rrecInput)

		rsec := make([]byte, OPAQUE_REGISTER_SECRET_LEN)
		rrec := make([]byte, OPAQUE_REGISTRATION_RECORD_LEN)
		copy(rsec, rsecInput)
		copy(rrec, rrecInput)
		rec, err := StoreUserRecord(rsec, rrec)
		if err == nil && len(rec) != OPAQUE_USER_RECORD_LEN {
			t.Fatal("StoreUserRecord succeeded with unexpected user record length")
		}
	})
}

func FuzzCreateCredentialResponse(f *testing.F) {
	fx := buildOpaqueFuzzFixtures(f)
	f.Add(fx.validPub, fx.userRecord, "opaque.fuzz.user")
	f.Add([]byte{}, fx.userRecord, "opaque.fuzz.user")
	f.Add(fx.validPub[:len(fx.validPub)-1], fx.userRecord, "opaque.fuzz.user")
	f.Add(fx.validPub, make([]byte, OPAQUE_USER_RECORD_LEN), "opaque.fuzz.user")
	f.Add(fx.validPub, fx.userRecord, "")

	f.Fuzz(func(t *testing.T, pubInput, recInput []byte, username string) {
		if len(pubInput) > 1<<16 || len(recInput) > 1<<16 || len(username) > 1<<17 {
			t.Skip()
		}
		_, _, _ = CreateCredentialResponse(pubInput, recInput, username)

		paddedPub := make([]byte, OPAQUE_USER_SESSION_PUBLIC_LEN)
		paddedRec := make([]byte, OPAQUE_USER_RECORD_LEN)
		copy(paddedPub, pubInput)
		copy(paddedRec, recInput)
		resp, authU, err := CreateCredentialResponse(paddedPub, paddedRec, username)
		if err == nil {
			if len(resp) != OPAQUE_SERVER_SESSION_LEN || len(authU) != OPAQUE_AUTH_U_LEN {
				t.Fatal("CreateCredentialResponse succeeded with unexpected buffer lengths")
			}
		}
	})
}

func FuzzUserAuth(f *testing.F) {
	fx := buildOpaqueFuzzFixtures(f)
	f.Add(fx.validAuthU, fx.validAuthU)
	f.Add(fx.validAuthU, make([]byte, OPAQUE_AUTH_U_LEN))
	f.Add([]byte{}, []byte{})

	f.Fuzz(func(t *testing.T, serverAuth, clientAuth []byte) {
		if len(serverAuth) > 1<<16 || len(clientAuth) > 1<<16 {
			t.Skip()
		}
		_ = UserAuth(serverAuth, clientAuth)
	})
}

func FuzzClientFinalizeRegistration(f *testing.F) {
	fx := buildOpaqueFuzzFixtures(f)
	f.Add(fx.usrCtx, fx.validRpub, "opaque.fuzz.user", "localhost")

	corruptedMax := append([]byte(nil), fx.usrCtx...)
	binary.NativeEndian.PutUint16(corruptedMax[OPAQUE_REGISTER_USER_SEC_LEN-2:OPAQUE_REGISTER_USER_SEC_LEN], math.MaxUint16)
	f.Add(corruptedMax, fx.validRpub, "opaque.fuzz.user", "localhost")
	f.Add(fx.usrCtx[:OPAQUE_REGISTER_USER_SEC_LEN], fx.validRpub, "opaque.fuzz.user", "localhost")

	f.Fuzz(func(t *testing.T, usrCtx, rpub []byte, username, serverID string) {
		if len(usrCtx) > 1<<16 || len(rpub) > 1<<16 || len(username) > 1<<17 || len(serverID) > 1<<17 {
			t.Skip()
		}
		rrec, exportKey, err := ClientFinalizeRegistration(usrCtx, rpub, username, serverID)
		if err == nil {
			if len(rrec) != OPAQUE_REGISTRATION_RECORD_LEN || len(exportKey) != OPAQUE_EXPORT_KEY_LEN {
				t.Fatal("ClientFinalizeRegistration succeeded with unexpected output lengths")
			}
		}
	})
}

func FuzzClientRecoverCredentials(f *testing.F) {
	fx := buildOpaqueFuzzFixtures(f)
	f.Add(fx.validSec, fx.validResp, "opaque.fuzz.user", OpaqueServerID())

	corruptedMax := append([]byte(nil), fx.validSec...)
	binary.NativeEndian.PutUint16(corruptedMax[OPAQUE_USER_SESSION_SECRET_LEN-2:OPAQUE_USER_SESSION_SECRET_LEN], math.MaxUint16)
	f.Add(corruptedMax, fx.validResp, "opaque.fuzz.user", OpaqueServerID())
	f.Add(fx.validSec[:OPAQUE_USER_SESSION_SECRET_LEN], fx.validResp, "opaque.fuzz.user", OpaqueServerID())

	f.Fuzz(func(t *testing.T, sec, resp []byte, username, serverID string) {
		if len(sec) > 1<<16 || len(resp) > 1<<16 || len(username) > 1<<17 || len(serverID) > 1<<17 {
			t.Skip()
		}
		sk, authU, exportKey, err := ClientRecoverCredentials(sec, resp, username, serverID)
		if err == nil {
			if len(sk) != OPAQUE_SHARED_SECRETBYTES || len(authU) != OPAQUE_AUTH_U_LEN || len(exportKey) != OPAQUE_EXPORT_KEY_LEN {
				t.Fatal("ClientRecoverCredentials succeeded with unexpected output lengths")
			}
		}
	})
}
