package handlers

import (
	"database/sql"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"

	"github.com/arkfile/Arkfile/auth"
	"github.com/arkfile/Arkfile/billing"
	"github.com/arkfile/Arkfile/config"
	"github.com/arkfile/Arkfile/database"
	"github.com/arkfile/Arkfile/logging"
	"github.com/arkfile/Arkfile/models"
	"github.com/arkfile/Arkfile/subbridge"
)

type subscriptionCheckoutRequest struct {
	PlanID string `json:"plan_id"`
}

func subscriptionsDisabledError() *echo.HTTPError {
	return echo.NewHTTPError(http.StatusForbidden, "Subscriptions are disabled on this instance")
}

func ListSubscriptionPlansHandler(c echo.Context) error {
	cfg, err := config.LoadConfig()
	if err != nil || !cfg.Subscriptions.Enabled {
		return subscriptionsDisabledError()
	}
	plans, err := models.ListPublicSubscriptionPlans(database.DB)
	if err != nil {
		logging.ErrorLogger.Printf("List subscription plans: %v", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to list plans")
	}
	return c.JSON(http.StatusOK, map[string]interface{}{
		"success": true,
		"plans":   plans,
	})
}

func GetMySubscriptionHandler(c echo.Context) error {
	username := auth.GetUsernameFromToken(c)
	if username == "" {
		return echo.NewHTTPError(http.StatusUnauthorized, "Authentication required")
	}
	cfg, err := config.LoadConfig()
	if err != nil || !cfg.Subscriptions.Enabled {
		return subscriptionsDisabledError()
	}
	sub, err := billing.GetActiveSubscription(database.DB, username)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to load subscription")
	}
	effectiveLimit, _ := billing.EffectiveStorageLimit(database.DB, username)
	user, _ := models.GetUserByUsername(database.DB, username)
	baseline := int64(models.DefaultStorageLimit)
	if user != nil {
		baseline = user.StorageLimitBytes
	}

	data := map[string]interface{}{
		"billing_mode":                  string(billing.EffectiveBillingMode(database.DB, username)),
		"baseline_storage_bytes":        baseline,
		"effective_storage_limit_bytes": effectiveLimit,
	}
	if sub != nil {
		subData := map[string]interface{}{
			"status":               sub.Status,
			"plan_id":              sub.PlanID,
			"plan_name":            sub.PlanName,
			"price_usd":            models.FormatPlanPriceUSD(sub.PlanPriceUSDCents),
			"plan_storage_bytes":   sub.PlanStorageBytes,
			"current_period_end":   sub.CurrentPeriodEnd.UTC().Format("2006-01-02T15:04:05Z07:00"),
			"cancel_at_period_end": sub.CancelAtPeriodEnd,
			"source":               sub.Source,
			"uploads_blocked":      billing.SubscriptionBlocksUpload(sub),
		}
		if sub.PastDueSince != nil {
			subData["past_due_since"] = sub.PastDueSince.UTC().Format("2006-01-02T15:04:05Z07:00")
		}
		if cfg.Subscriptions.PastDueGraceDays > 0 {
			subData["past_due_grace_days"] = cfg.Subscriptions.PastDueGraceDays
		}
		data["subscription"] = subData
	}
	return c.JSON(http.StatusOK, map[string]interface{}{"success": true, "data": data})
}

func CreateSubscriptionCheckoutHandler(c echo.Context) error {
	username := auth.GetUsernameFromToken(c)
	if username == "" {
		return echo.NewHTTPError(http.StatusUnauthorized, "Authentication required")
	}
	cfg, err := config.LoadConfig()
	if err != nil || !cfg.Subscriptions.Enabled {
		return subscriptionsDisabledError()
	}
	if !cfg.Subscriptions.BridgeEnabled {
		return echo.NewHTTPError(http.StatusServiceUnavailable, "Paid subscriptions are disabled on this instance")
	}

	var req subscriptionCheckoutRequest
	if err := c.Bind(&req); err != nil || strings.TrimSpace(req.PlanID) == "" {
		return echo.NewHTTPError(http.StatusBadRequest, "plan_id is required")
	}
	plan, err := models.GetSubscriptionPlan(database.DB, req.PlanID)
	if err != nil || !plan.IsActive || !plan.IsPublic {
		return echo.NewHTTPError(http.StatusBadRequest, "Invalid or unavailable plan")
	}

	active, err := billing.GetActiveSubscription(database.DB, username)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to check subscription state")
	}
	if active != nil {
		return echo.NewHTTPError(http.StatusConflict,
			"You already have an active subscription. Manage your plan from billing or use `arkfile-client subscription portal`.")
	}
	if err := models.ExpireStalePendingSubscriptionCheckouts(database.DB, username); err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to check checkout state")
	}

	checkoutID := ""
	now := time.Now().UTC().Truncate(time.Second)
	issuedAt := now
	const checkoutTokenReuseWindow = subbridge.TokenLifetime - 2*time.Minute
	pending, err := models.GetPendingSubscriptionCheckout(database.DB, username)
	if err == nil && pending != nil {
		if pending.PlanID != plan.PlanID {
			return echo.NewHTTPError(http.StatusConflict, "You already have a subscription checkout in progress.")
		}
		// Reuse the pending checkout with its original issue timestamp while its
		// start token is still well inside the lifetime window so SubscriptionBridge
		// sees the exact same request fingerprint on retry. Once near/past expiry,
		// expire the pending row and start a fresh checkout_id.
		pendingIssuedAt := pending.CreatedAt.UTC().Truncate(time.Second)
		age := now.Sub(pendingIssuedAt)
		if !pendingIssuedAt.IsZero() && age >= -subbridge.SignatureMaxSkew && age < checkoutTokenReuseWindow {
			checkoutID = pending.CheckoutID
			issuedAt = pendingIssuedAt
		} else {
			if err := models.UpdateSubscriptionCheckout(database.DB, pending.CheckoutID, "expired", ""); err != nil {
				return echo.NewHTTPError(http.StatusInternalServerError, "Failed to expire stale checkout")
			}
		}
	} else if err != nil && err != sql.ErrNoRows {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to check checkout state")
	}

	if checkoutID == "" {
		checkoutID = "subchk_" + strings.ReplaceAll(uuid.New().String(), "-", "")
		if err := models.CreateSubscriptionCheckout(database.DB, &models.SubscriptionCheckout{
			CheckoutID: checkoutID,
			Username:   username,
			PlanID:     plan.PlanID,
			Status:     "pending",
			CreatedAt:  issuedAt,
		}); err != nil {
			return echo.NewHTTPError(http.StatusInternalServerError, "Failed to create checkout")
		}
	}

	returnURL := cfg.Subscriptions.ReturnURL
	if returnURL == "" {
		returnURL = strings.TrimRight(cfg.Server.BaseURL, "/") + "/?subscription=return"
	}
	checkoutURL, err := billing.CreateCheckoutURLAt(cfg.Subscriptions, checkoutID, plan.PlanID, returnURL, issuedAt)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to sign checkout token")
	}

	return c.JSON(http.StatusOK, map[string]interface{}{
		"success": true,
		"data": map[string]interface{}{
			"checkout_url": checkoutURL,
			"checkout_id":  checkoutID,
		},
	})
}

func CreateSubscriptionPortalHandler(c echo.Context) error {
	username := auth.GetUsernameFromToken(c)
	if username == "" {
		return echo.NewHTTPError(http.StatusUnauthorized, "Authentication required")
	}
	cfg, err := config.LoadConfig()
	if err != nil || !cfg.Subscriptions.Enabled {
		return subscriptionsDisabledError()
	}
	if !cfg.Subscriptions.BridgeEnabled {
		return echo.NewHTTPError(http.StatusServiceUnavailable, "Paid subscriptions are disabled on this instance")
	}

	sub, err := billing.GetActiveSubscription(database.DB, username)
	if err != nil || sub == nil || sub.Source != "bridge" {
		return echo.NewHTTPError(http.StatusBadRequest, "No paid subscription to manage")
	}

	returnURL := cfg.Subscriptions.ReturnURL
	if returnURL == "" {
		returnURL = strings.TrimRight(cfg.Server.BaseURL, "/") + "/"
	}
	portalURL, err := billing.CreatePortalURL(cfg.Subscriptions, sub.SubscriptionRef, returnURL)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to sign portal token")
	}

	return c.JSON(http.StatusOK, map[string]interface{}{
		"success": true,
		"data": map[string]interface{}{
			"portal_url": portalURL,
		},
	})
}

func SubscriptionBridgeWebhookHandler(c echo.Context) error {
	cfg, err := config.LoadConfig()
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Internal configuration error")
	}
	if !cfg.Subscriptions.Enabled || !cfg.Subscriptions.BridgeEnabled {
		return echo.NewHTTPError(http.StatusServiceUnavailable, "Subscription bridge is disabled")
	}

	const maxCallbackBody = 64 << 10
	body, err := io.ReadAll(io.LimitReader(c.Request().Body, maxCallbackBody+1))
	if err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "Failed to read body")
	}
	if len(body) > maxCallbackBody {
		return echo.NewHTTPError(http.StatusRequestEntityTooLarge, "Request body too large")
	}
	keys, err := subbridge.DeriveKeys(cfg.Subscriptions.BridgePairingRoot)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Internal configuration error")
	}
	sig := c.Request().Header.Get(subbridge.SignatureHeaderName)
	if err := subbridge.VerifyWebhookSignature(keys.Callback, body, sig); err != nil {
		logging.ErrorLogger.Printf("Subscription bridge webhook signature failed: %v", err)
		return echo.NewHTTPError(http.StatusUnauthorized, "Invalid signature")
	}

	var payload subbridge.CallbackPayload
	if err := subbridge.DecodeCallback(body, &payload); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "Invalid JSON")
	}

	if err := billing.ProcessSubscriptionBridgeCallbackBody(database.DB, &payload, body); err != nil {
		logging.ErrorLogger.Printf("Subscription bridge webhook processing failed: %v", err)
		if errors.Is(err, billing.ErrInvalidSubscriptionBridgePayload) {
			return echo.NewHTTPError(http.StatusBadRequest, "Invalid subscription bridge event")
		}
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to process subscription bridge event")
	}

	return c.JSON(http.StatusOK, map[string]interface{}{"success": true})
}
