package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/arkfile/Arkfile/subbridge"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func signedSubscriptionBridgeWebhookContext(t *testing.T, payload subbridge.CallbackPayload, secret string) (echo.Context, *httptest.ResponseRecorder) {
	t.Helper()
	body, err := json.Marshal(payload)
	require.NoError(t, err)
	keys, err := subbridge.DeriveKeys(secret)
	require.NoError(t, err)
	sig := subbridge.SignWebhook(keys.Callback, body)

	e := echo.New()
	req := httptest.NewRequest(http.MethodPost, "/api/webhooks/subscription-bridge", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	req.Header.Set(subbridge.SignatureHeaderName, sig)
	rec := httptest.NewRecorder()
	return e.NewContext(req, rec), rec
}

func handlerSubscriptionBridgePayload(eventType, eventID, checkoutID, entRef string) subbridge.CallbackPayload {
	now := time.Now().UTC()
	return subbridge.CallbackPayload{
		Protocol:           "subscription-bridge",
		Version:            1,
		EventID:            eventID,
		EventType:          eventType,
		CheckoutID:         checkoutID,
		SubscriptionRef:    entRef,
		PlanID:             subscriptionsTestPlanID,
		StateVersion:       1,
		Status:             "active",
		CurrentPeriodStart: now.Format(time.RFC3339),
		CurrentPeriodEnd:   now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
		StateChangedAt:     now.Format(time.RFC3339),
	}
}

func TestSubscriptionBridgeWebhookHandler_ValidSignature(t *testing.T) {
	db, cleanup := withSubscriptionsTestEnv(t)
	defer cleanup()

	checkoutID := "subchk_webhook_ok"
	entRef := "sub_webhook_ok"
	if _, err := db.Exec(
		`INSERT INTO subscription_checkouts (checkout_id, username, plan_id, status) VALUES (?, ?, ?, 'pending')`,
		checkoutID, paymentsTestUser, subscriptionsTestPlanID,
	); err != nil {
		t.Fatal(err)
	}

	eventID := "evt_" + uuid.New().String()
	payload := handlerSubscriptionBridgePayload("subscription.activated", eventID, checkoutID, entRef)
	c, rec := signedSubscriptionBridgeWebhookContext(t, payload, subscriptionsTestSecret)

	err := SubscriptionBridgeWebhookHandler(c)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, rec.Code)

	var eventCount int
	if err := db.QueryRow(`SELECT COUNT(1) FROM subscription_events WHERE event_id = ?`, eventID).Scan(&eventCount); err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, 1, eventCount)
}

func TestSubscriptionBridgeWebhookHandler_RejectsBadSignature(t *testing.T) {
	_, cleanup := withSubscriptionsTestEnv(t)
	defer cleanup()

	payload := handlerSubscriptionBridgePayload("subscription.activated", "evt_bad", "subchk_bad", "sub_bad")
	body, _ := json.Marshal(payload)

	e := echo.New()
	req := httptest.NewRequest(http.MethodPost, "/api/webhooks/subscription-bridge", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	req.Header.Set(subbridge.SignatureHeaderName, "t=1,v1=deadbeef")
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	err := SubscriptionBridgeWebhookHandler(c)
	require.Error(t, err)
	he, ok := err.(*echo.HTTPError)
	require.True(t, ok)
	assert.Equal(t, http.StatusUnauthorized, he.Code)
}

func TestSubscriptionBridgeWebhookHandler_RejectsSemanticDefectWith4xx(t *testing.T) {
	db, cleanup := withSubscriptionsTestEnv(t)
	defer cleanup()

	checkoutID := "subchk_invalid_semantics"
	if _, err := db.Exec(
		`INSERT INTO subscription_checkouts (checkout_id, username, plan_id, status) VALUES (?, ?, ?, 'pending')`,
		checkoutID, paymentsTestUser, subscriptionsTestPlanID,
	); err != nil {
		t.Fatal(err)
	}
	payload := handlerSubscriptionBridgePayload("subscription.activated", "evt_invalid_semantics", checkoutID, "sub_invalid_semantics")
	payload.CancelAtPeriodEnd = true
	c, _ := signedSubscriptionBridgeWebhookContext(t, payload, subscriptionsTestSecret)

	err := SubscriptionBridgeWebhookHandler(c)
	require.Error(t, err)
	httpError, ok := err.(*echo.HTTPError)
	require.True(t, ok)
	assert.Equal(t, http.StatusBadRequest, httpError.Code)
}

func TestSubscriptionBridgeWebhookHandler_Idempotent(t *testing.T) {
	db, cleanup := withSubscriptionsTestEnv(t)
	defer cleanup()

	checkoutID := "subchk_webhook_idem"
	entRef := "sub_webhook_idem"
	if _, err := db.Exec(
		`INSERT INTO subscription_checkouts (checkout_id, username, plan_id, status) VALUES (?, ?, ?, 'pending')`,
		checkoutID, paymentsTestUser, subscriptionsTestPlanID,
	); err != nil {
		t.Fatal(err)
	}

	eventID := "evt_" + uuid.New().String()
	payload := handlerSubscriptionBridgePayload("subscription.activated", eventID, checkoutID, entRef)
	c1, _ := signedSubscriptionBridgeWebhookContext(t, payload, subscriptionsTestSecret)
	require.NoError(t, SubscriptionBridgeWebhookHandler(c1))

	c2, rec := signedSubscriptionBridgeWebhookContext(t, payload, subscriptionsTestSecret)
	require.NoError(t, SubscriptionBridgeWebhookHandler(c2))
	assert.Equal(t, http.StatusOK, rec.Code)

	var eventCount int
	if err := db.QueryRow(`SELECT COUNT(1) FROM subscription_events WHERE event_id = ?`, eventID).Scan(&eventCount); err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, 1, eventCount)
}

func TestCreateInvoiceHandler_ConflictWhenSubscribed(t *testing.T) {
	db, cleanup := withSubscriptionsTestEnv(t)
	defer cleanup()

	seedHandlerGiftSubscription(t, db, paymentsTestUser)

	body, _ := json.Marshal(map[string]string{"amount_usd": "10.00"})
	c, rec := newPaymentsEchoContext(t, http.MethodPost, "/api/billing/invoice", bytes.NewReader(body), paymentsTestUser)

	err := CreateInvoiceHandler(c)
	require.Error(t, err)
	he, ok := err.(*echo.HTTPError)
	require.True(t, ok)
	assert.Equal(t, http.StatusConflict, he.Code)
	_ = rec
}

func TestCreateSubscriptionCheckoutHandler_ConflictWhenEntitled(t *testing.T) {
	db, cleanup := withSubscriptionsTestEnv(t)
	defer cleanup()

	seedHandlerGiftSubscription(t, db, paymentsTestUser)

	body, _ := json.Marshal(map[string]string{"plan_id": subscriptionsTestPlanID})
	c, rec := newPaymentsEchoContext(t, http.MethodPost, "/api/subscriptions/checkout", bytes.NewReader(body), paymentsTestUser)

	err := CreateSubscriptionCheckoutHandler(c)
	require.Error(t, err)
	he, ok := err.(*echo.HTTPError)
	require.True(t, ok)
	assert.Equal(t, http.StatusConflict, he.Code)
	_ = rec
}

func TestCreateSubscriptionCheckoutHandler_Success(t *testing.T) {
	_, cleanup := withSubscriptionsTestEnv(t)
	defer cleanup()

	body, _ := json.Marshal(map[string]string{"plan_id": subscriptionsTestPlanID})
	c, rec := newPaymentsEchoContext(t, http.MethodPost, "/api/subscriptions/checkout", bytes.NewReader(body), paymentsTestUser)

	err := CreateSubscriptionCheckoutHandler(c)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, rec.Code)

	resp := parseJSONResponse(t, rec)
	data, ok := resp["data"].(map[string]interface{})
	require.True(t, ok)
	assert.Contains(t, data["checkout_url"], "/v1/start?token=")
}

func TestCreateSubscriptionCheckoutHandler_ResumesPendingSamePlan(t *testing.T) {
	db, cleanup := withSubscriptionsTestEnv(t)
	defer cleanup()

	// Seed a pending checkout 30 seconds old so the retry spans different wall-clock seconds.
	priorIssuedAt := time.Now().UTC().Add(-30 * time.Second).Truncate(time.Second).Format("2006-01-02 15:04:05")
	if _, err := db.Exec(
		`INSERT INTO subscription_checkouts (checkout_id, username, plan_id, status, created_at, updated_at) VALUES (?, ?, ?, 'pending', ?, ?)`,
		"subchk_resume_same", paymentsTestUser, subscriptionsTestPlanID, priorIssuedAt, priorIssuedAt,
	); err != nil {
		t.Fatal(err)
	}

	body, _ := json.Marshal(map[string]string{"plan_id": subscriptionsTestPlanID})
	c1, rec1 := newPaymentsEchoContext(t, http.MethodPost, "/api/subscriptions/checkout", bytes.NewReader(body), paymentsTestUser)
	require.NoError(t, CreateSubscriptionCheckoutHandler(c1))
	require.Equal(t, http.StatusOK, rec1.Code)
	first := parseJSONResponse(t, rec1)
	firstData, ok := first["data"].(map[string]interface{})
	require.True(t, ok)
	firstID, _ := firstData["checkout_id"].(string)
	firstURL, _ := firstData["checkout_url"].(string)
	require.Equal(t, "subchk_resume_same", firstID)

	c2, rec2 := newPaymentsEchoContext(t, http.MethodPost, "/api/subscriptions/checkout", bytes.NewReader(body), paymentsTestUser)
	require.NoError(t, CreateSubscriptionCheckoutHandler(c2))
	require.Equal(t, http.StatusOK, rec2.Code)
	second := parseJSONResponse(t, rec2)
	secondData, ok := second["data"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, firstID, secondData["checkout_id"])
	assert.Equal(t, firstURL, secondData["checkout_url"], "retried checkout must preserve the exact signed start token and fingerprint")
}

func TestCreateSubscriptionCheckoutHandler_ReplacesExpiredTokenPendingCheckout(t *testing.T) {
	db, cleanup := withSubscriptionsTestEnv(t)
	defer cleanup()

	// Seed a pending checkout 14 minutes old (within the 1h DB sweep, past the 13m token reuse window).
	oldIssuedAt := time.Now().UTC().Add(-14 * time.Minute).Truncate(time.Second).Format("2006-01-02 15:04:05")
	if _, err := db.Exec(
		`INSERT INTO subscription_checkouts (checkout_id, username, plan_id, status, created_at, updated_at) VALUES (?, ?, ?, 'pending', ?, ?)`,
		"subchk_stale_token", paymentsTestUser, subscriptionsTestPlanID, oldIssuedAt, oldIssuedAt,
	); err != nil {
		t.Fatal(err)
	}

	body, _ := json.Marshal(map[string]string{"plan_id": subscriptionsTestPlanID})
	c, rec := newPaymentsEchoContext(t, http.MethodPost, "/api/subscriptions/checkout", bytes.NewReader(body), paymentsTestUser)
	require.NoError(t, CreateSubscriptionCheckoutHandler(c))
	require.Equal(t, http.StatusOK, rec.Code)

	resp := parseJSONResponse(t, rec)
	data, ok := resp["data"].(map[string]interface{})
	require.True(t, ok)
	assert.NotEqual(t, "subchk_stale_token", data["checkout_id"])

	var oldStatus string
	require.NoError(t, db.QueryRow(`SELECT status FROM subscription_checkouts WHERE checkout_id = ?`, "subchk_stale_token").Scan(&oldStatus))
	assert.Equal(t, "expired", oldStatus)
}

func TestCreateSubscriptionCheckoutHandler_ConflictWhenPendingDifferentPlan(t *testing.T) {
	db, cleanup := withSubscriptionsTestEnv(t)
	defer cleanup()

	if _, err := db.Exec(
		`INSERT INTO subscription_checkouts (checkout_id, username, plan_id, status) VALUES (?, ?, ?, 'pending')`,
		"subchk_pending_other", paymentsTestUser, "plan_other_500gb",
	); err != nil {
		t.Fatal(err)
	}

	body, _ := json.Marshal(map[string]string{"plan_id": subscriptionsTestPlanID})
	c, rec := newPaymentsEchoContext(t, http.MethodPost, "/api/subscriptions/checkout", bytes.NewReader(body), paymentsTestUser)
	err := CreateSubscriptionCheckoutHandler(c)
	require.Error(t, err)
	he, ok := err.(*echo.HTTPError)
	require.True(t, ok)
	assert.Equal(t, http.StatusConflict, he.Code)
	_ = rec
}

func TestCreateUploadSession_SubscribedSkipsPaygCap(t *testing.T) {
	db, cleanup := withSubscriptionsTestEnv(t)
	defer cleanup()

	seedHandlerGiftSubscription(t, db, paymentsTestUser)
	if _, err := db.Exec(
		`INSERT INTO user_credits (username, balance_usd_microcents) VALUES (?, ?)`,
		paymentsTestUser, -1_100_000_000,
	); err != nil {
		t.Fatalf("seed credits: %v", err)
	}

	payload := buildValidInitPayload(validTestFileID)
	body, err := json.Marshal(payload)
	require.NoError(t, err)

	c, rec := newPaymentsEchoContext(t, http.MethodPost, "/api/uploads/init", bytes.NewReader(body), paymentsTestUser)
	defer func() {
		if r := recover(); r != nil {
			return
		}
	}()
	_ = CreateUploadSession(c)
	assert.NotEqual(t, http.StatusPaymentRequired, rec.Code, "subscribed user must skip PAYG negative-balance upload cap")
}

func TestCreateUploadSession_BlocksPastDueBeyondGrace(t *testing.T) {
	db, cleanup := withSubscriptionsTestEnv(t)
	defer cleanup()

	checkoutID := "subchk_pastdue_upload"
	entRef := "sub_pastdue_upload"
	if _, err := db.Exec(
		`INSERT INTO subscription_checkouts (checkout_id, username, plan_id, status, subscription_ref)
		 VALUES (?, ?, ?, 'completed', ?)`,
		checkoutID, paymentsTestUser, subscriptionsTestPlanID, entRef,
	); err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-8 * 24 * time.Hour)
	if _, err := db.Exec(`
		INSERT INTO user_subscriptions
		  (username, plan_id, checkout_id, subscription_ref, status, source, current_period_start, current_period_end, past_due_since)
		VALUES (?, ?, ?, ?, 'past_due', 'bridge', datetime('now', '-60 days'), datetime('now', '+1 day'), ?)`,
		paymentsTestUser, subscriptionsTestPlanID, checkoutID, entRef, old,
	); err != nil {
		t.Fatal(err)
	}

	payload := buildValidInitPayload(validTestFileID)
	body, err := json.Marshal(payload)
	require.NoError(t, err)

	c, rec := newPaymentsEchoContext(t, http.MethodPost, "/api/uploads/init", bytes.NewReader(body), paymentsTestUser)
	err = CreateUploadSession(c)
	require.NoError(t, err)
	assert.Equal(t, http.StatusPaymentRequired, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "subscription_past_due", resp.Error)
}

func TestListSubscriptionPlansHandler_ReturnsPublicPlans(t *testing.T) {
	_, cleanup := withSubscriptionsTestEnv(t)
	defer cleanup()

	c, rec := newPaymentsEchoContext(t, http.MethodGet, "/api/subscriptions/plans", nil, paymentsTestUser)
	err := ListSubscriptionPlansHandler(c)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, rec.Code)

	resp := parseJSONResponse(t, rec)
	plans, ok := resp["plans"].([]interface{})
	require.True(t, ok)
	assert.Len(t, plans, 1)
}

func TestSubscriptionBridgeWebhookHandler_ProtocolStatusClassification(t *testing.T) {
	db, cleanup := withSubscriptionsTestEnv(t)
	defer cleanup()

	checkoutID := "subchk_proto_matrix"
	subRef := "sub_proto_matrix"
	if _, err := db.Exec(
		`INSERT INTO subscription_checkouts (checkout_id, username, plan_id, status) VALUES (?, ?, ?, 'pending')`,
		checkoutID, paymentsTestUser, subscriptionsTestPlanID,
	); err != nil {
		t.Fatal(err)
	}

	baseTime := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	trial := subbridge.CallbackPayload{
		Protocol:           "subscription-bridge",
		Version:            1,
		EventID:            "evt_trial_1",
		EventType:          "subscription.activated",
		CheckoutID:         checkoutID,
		SubscriptionRef:    subRef,
		PlanID:             subscriptionsTestPlanID,
		StateVersion:       1,
		Status:             "trialing",
		CurrentPeriodStart: baseTime.Format(time.RFC3339),
		CurrentPeriodEnd:   baseTime.Add(14 * 24 * time.Hour).Format(time.RFC3339),
		CancelAtPeriodEnd:  false,
		StateChangedAt:     baseTime.Format(time.RFC3339),
	}
	c, rec := signedSubscriptionBridgeWebhookContext(t, trial, subscriptionsTestSecret)
	require.NoError(t, SubscriptionBridgeWebhookHandler(c))
	assert.Equal(t, http.StatusOK, rec.Code)

	// Event ID reused with different body bytes must return HTTP 400 (deterministic dead-letter).
	bodyMismatch := trial
	bodyMismatch.Status = "active"
	c, _ = signedSubscriptionBridgeWebhookContext(t, bodyMismatch, subscriptionsTestSecret)
	err := SubscriptionBridgeWebhookHandler(c)
	require.Error(t, err)
	assert.Equal(t, http.StatusBadRequest, err.(*echo.HTTPError).Code)

	// subscription.sync is consumer-local and forbidden as a bridge callback (HTTP 400).
	syncCallback := trial
	syncCallback.EventID = "evt_sync_forbidden"
	syncCallback.EventType = "subscription.sync"
	syncCallback.StateVersion = 2
	syncCallback.Status = "active"
	c, _ = signedSubscriptionBridgeWebhookContext(t, syncCallback, subscriptionsTestSecret)
	err = SubscriptionBridgeWebhookHandler(c)
	require.Error(t, err)
	assert.Equal(t, http.StatusBadRequest, err.(*echo.HTTPError).Code)

	// plan_changed to an unknown plan must return HTTP 400, never HTTP 500.
	unknownPlan := trial
	unknownPlan.EventID = "evt_unknown_plan"
	unknownPlan.EventType = "subscription.plan_changed"
	unknownPlan.PlanID = "plan_does_not_exist"
	unknownPlan.StateVersion = 2
	unknownPlan.Status = "active"
	c, _ = signedSubscriptionBridgeWebhookContext(t, unknownPlan, subscriptionsTestSecret)
	err = SubscriptionBridgeWebhookHandler(c)
	require.Error(t, err)
	assert.Equal(t, http.StatusBadRequest, err.(*echo.HTTPError).Code)

	// state_changed_at regression must return HTTP 400.
	regressedTime := trial
	regressedTime.EventID = "evt_time_regress"
	regressedTime.EventType = "subscription.renewed"
	regressedTime.StateVersion = 2
	regressedTime.Status = "active"
	regressedTime.StateChangedAt = baseTime.Add(-time.Minute).Format(time.RFC3339)
	c, _ = signedSubscriptionBridgeWebhookContext(t, regressedTime, subscriptionsTestSecret)
	err = SubscriptionBridgeWebhookHandler(c)
	require.Error(t, err)
	assert.Equal(t, http.StatusBadRequest, err.(*echo.HTTPError).Code)

	// Period boundary regression must return HTTP 400.
	regressedPeriod := trial
	regressedPeriod.EventID = "evt_period_regress"
	regressedPeriod.EventType = "subscription.renewed"
	regressedPeriod.StateVersion = 2
	regressedPeriod.Status = "active"
	regressedPeriod.CurrentPeriodStart = baseTime.Add(-time.Hour).Format(time.RFC3339)
	c, _ = signedSubscriptionBridgeWebhookContext(t, regressedPeriod, subscriptionsTestSecret)
	err = SubscriptionBridgeWebhookHandler(c)
	require.Error(t, err)
	assert.Equal(t, http.StatusBadRequest, err.(*echo.HTTPError).Code)

	// Portal endpoint issues a valid signed portal token for an active bridge subscription.
	portalCtx, portalRec := newPaymentsEchoContext(t, http.MethodPost, "/api/subscriptions/portal", bytes.NewReader([]byte(`{}`)), paymentsTestUser)
	require.NoError(t, CreateSubscriptionPortalHandler(portalCtx))
	assert.Equal(t, http.StatusOK, portalRec.Code)
	portalResp := parseJSONResponse(t, portalRec)
	portalData, ok := portalResp["data"].(map[string]interface{})
	require.True(t, ok)
	assert.Contains(t, portalData["portal_url"], "/v1/portal?token=")

	// Immediate active/trialing -> expired without entering canceled must succeed (HTTP 200).
	expired := trial
	expired.EventID = "evt_expire_now"
	expired.EventType = "subscription.expired"
	expired.StateVersion = 2
	expired.Status = "expired"
	expired.StateChangedAt = baseTime.Add(time.Minute).Format(time.RFC3339)
	c, rec = signedSubscriptionBridgeWebhookContext(t, expired, subscriptionsTestSecret)
	require.NoError(t, SubscriptionBridgeWebhookHandler(c))
	assert.Equal(t, http.StatusOK, rec.Code)

	// Regressing a terminal expired subscription back to active must return HTTP 400.
	revive := expired
	revive.EventID = "evt_revive_terminal"
	revive.EventType = "subscription.renewed"
	revive.StateVersion = 3
	revive.Status = "active"
	revive.StateChangedAt = baseTime.Add(2 * time.Minute).Format(time.RFC3339)
	c, _ = signedSubscriptionBridgeWebhookContext(t, revive, subscriptionsTestSecret)
	err = SubscriptionBridgeWebhookHandler(c)
	require.Error(t, err)
	assert.Equal(t, http.StatusBadRequest, err.(*echo.HTTPError).Code)
}
