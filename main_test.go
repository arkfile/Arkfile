package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"

	"github.com/arkfile/Arkfile/database"
	"github.com/arkfile/Arkfile/storage"
)

type stubStorageProvider struct {
	storage.ObjectStorageProvider
}

func TestHealthAndReadyzRoutes(t *testing.T) {
	origDB := database.DB
	origRegistry := storage.Registry
	t.Cleanup(func() {
		database.DB = origDB
		storage.Registry = origRegistry
	})

	e := echo.New()
	registerHealthRoutes(e)

	t.Run("healthz returns alive", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		require.JSONEq(t, `{"status":"alive"}`, rec.Body.String())
	})

	t.Run("readyz returns ready without internal service keys", func(t *testing.T) {
		db, mock, err := sqlmock.New(sqlmock.MonitorPingsOption(true))
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })
		mock.ExpectPing()

		database.DB = db
		storage.Registry = storage.NewProviderRegistry(stubStorageProvider{}, "primary")

		req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		require.JSONEq(t, `{"status":"ready"}`, rec.Body.String())
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("readyz scrubs database error details on failure", func(t *testing.T) {
		db, mock, err := sqlmock.New(sqlmock.MonitorPingsOption(true))
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })
		mock.ExpectPing().WillReturnError(errors.New("dial tcp 127.0.0.1:4001: connect: connection refused"))

		database.DB = db
		storage.Registry = storage.NewProviderRegistry(stubStorageProvider{}, "primary")

		req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		require.Equal(t, http.StatusServiceUnavailable, rec.Code)
		require.JSONEq(t, `{"status":"not ready"}`, rec.Body.String())
		require.NotContains(t, rec.Body.String(), "rqlite")
		require.NotContains(t, rec.Body.String(), "4001")
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("readyz returns not ready when storage is uninitialized", func(t *testing.T) {
		db, mock, err := sqlmock.New(sqlmock.MonitorPingsOption(true))
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })
		mock.ExpectPing()

		database.DB = db
		storage.Registry = nil

		req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		require.Equal(t, http.StatusServiceUnavailable, rec.Code)
		require.JSONEq(t, `{"status":"not ready"}`, rec.Body.String())
		require.NoError(t, mock.ExpectationsWereMet())
	})
}
