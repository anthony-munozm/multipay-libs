package iam

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/anthony-munozm/multipay-libs/logger"
	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	"go.uber.org/zap"
)

const (
	revTestSigningKey = "rev-test-signing-key"
	revTestIssuer     = "multipay-rev-test"
	revTestAudience   = "multipay-rev-test-aud"
	revTestSub        = "3F1C2A9E-7B4D-4E1A-9C2F-5D8E6A1B0C47"
	revTestOwnerType  = "customer"
	revTestOwnerID    = "a7d3e5f1-2b4c-4d6e-8f0a-1c3e5b7d9f2a"
)

type fakeRevocationStore struct {
	marks map[string]int64
	err   error
}

func (f *fakeRevocationStore) GetMarks(_ context.Context, keys ...string) ([]int64, error) {
	if f.err != nil {
		return nil, f.err
	}
	out := make([]int64, len(keys))
	for i, k := range keys {
		out[i] = f.marks[k]
	}
	return out, nil
}

func (f *fakeRevocationStore) SetMark(_ context.Context, key string, since int64, ttl time.Duration) error {
	if f.err != nil {
		return f.err
	}
	if ttl <= 0 {
		return nil
	}
	if f.marks[key] < since {
		f.marks[key] = since
	}
	return nil
}

func setupRevocationTest(t *testing.T, store *fakeRevocationStore) {
	t.Helper()
	if logger.Logger == nil {
		logger.Logger = zap.NewNop()
	}
	t.Setenv("JWT_REQUIRED", "true")
	t.Setenv("IAM_JWT_SIGNING_KEY", revTestSigningKey)
	t.Setenv("IAM_JWT_ISSUER", revTestIssuer)
	t.Setenv("IAM_JWT_AUDIENCE", revTestAudience)
	t.Setenv("GOOGLE_OIDC_ENABLED", "false")
	t.Setenv("IAM_REVOCATION_CHECK_ENABLED", "")
	SetRevocationStore(store)
	t.Cleanup(func() { SetRevocationStore(nil) })
}

func signRevTestToken(t *testing.T, kind string, iat time.Time) string {
	t.Helper()
	claims := jwt.MapClaims{
		"sub":          revTestSub,
		"subject_kind": kind,
		"user_type":    "customer_admin",
		"country_code": "CR",
		"owner_type":   revTestOwnerType,
		"owner_id":     revTestOwnerID,
		"roles":        []string{"customer_admin"},
		"scopes":       []string{"public.payment.create"},
		"iss":          revTestIssuer,
		"aud":          revTestAudience,
		"iat":          iat.Unix(),
		"exp":          iat.Add(30 * time.Minute).Unix(),
	}
	s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(revTestSigningKey))
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return s
}

func newRevocationServer(seen *string) *echo.Echo {
	e := echo.New()
	ok := func(c echo.Context) error {
		if seen != nil {
			*seen = c.Request().Header.Get("Authorization")
		}
		return c.String(http.StatusOK, "ok")
	}
	api := e.Group("/api/public/v1")
	api.Use(IAMAuthMiddleware)
	api.GET("/accounts", ok)
	api.POST("/transactions/payments", ok)
	api.POST("/transactions/payments/search", ok)
	return e
}

func doRevRequest(e *echo.Echo, method, path, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Idempotency-Key", "idem-1")
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	return rec
}

func responseCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body map[string]interface{}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	code, _ := body["code"].(string)
	return code
}

func TestTokenIssuedBeforeUserMarkIsRevoked(t *testing.T) {
	now := time.Now()
	store := &fakeRevocationStore{marks: map[string]int64{
		RevocationUserKey(revTestSub): now.Unix(),
	}}
	setupRevocationTest(t, store)
	e := newRevocationServer(nil)

	for _, kind := range []string{"service", "human"} {
		token := signRevTestToken(t, kind, now.Add(-10*time.Minute))
		for _, tc := range []struct{ method, path string }{
			{http.MethodGet, "/api/public/v1/accounts"},
			{http.MethodPost, "/api/public/v1/transactions/payments"},
		} {
			rec := doRevRequest(e, tc.method, tc.path, token)
			if rec.Code != http.StatusUnauthorized || responseCode(t, rec) != ErrCodeTokenRevoked {
				t.Errorf("%s %s %s: got %d %q, want 401 %s", kind, tc.method, tc.path, rec.Code, responseCode(t, rec), ErrCodeTokenRevoked)
			}
		}
	}
}

func TestTokenIssuedBeforeOwnerMarkIsRevoked(t *testing.T) {
	now := time.Now()
	store := &fakeRevocationStore{marks: map[string]int64{
		// Mayúsculas/minúsculas no deben importar.
		RevocationOwnerKey("CUSTOMER", "A7D3E5F1-2B4C-4D6E-8F0A-1C3E5B7D9F2A"): now.Unix(),
	}}
	setupRevocationTest(t, store)
	e := newRevocationServer(nil)

	rec := doRevRequest(e, http.MethodGet, "/api/public/v1/accounts", signRevTestToken(t, "service", now.Add(-time.Minute)))
	if rec.Code != http.StatusUnauthorized || responseCode(t, rec) != ErrCodeTokenRevoked {
		t.Fatalf("got %d %q, want 401 %s", rec.Code, responseCode(t, rec), ErrCodeTokenRevoked)
	}
}

func TestTokenIssuedAfterMarkWorks(t *testing.T) {
	now := time.Now()
	store := &fakeRevocationStore{marks: map[string]int64{
		RevocationUserKey(revTestSub):                        now.Add(-time.Hour).Unix(),
		RevocationOwnerKey(revTestOwnerType, revTestOwnerID): now.Add(-time.Hour).Unix(),
	}}
	setupRevocationTest(t, store)
	e := newRevocationServer(nil)

	rec := doRevRequest(e, http.MethodPost, "/api/public/v1/transactions/payments", signRevTestToken(t, "service", now))
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d (%s), want 200", rec.Code, rec.Body.String())
	}
}

func TestStoreUnavailableAllowsReadsAndRejectsWrites(t *testing.T) {
	store := &fakeRevocationStore{err: ErrRevocationStoreUnavailable}
	setupRevocationTest(t, store)
	RegisterRevocationFailOpenRoute(http.MethodPost, "/api/public/v1/transactions/payments/search")
	e := newRevocationServer(nil)
	token := signRevTestToken(t, "service", time.Now())

	if rec := doRevRequest(e, http.MethodGet, "/api/public/v1/accounts", token); rec.Code != http.StatusOK {
		t.Errorf("GET: got %d, want 200", rec.Code)
	}
	if rec := doRevRequest(e, http.MethodPost, "/api/public/v1/transactions/payments/search", token); rec.Code != http.StatusOK {
		t.Errorf("POST search (registered read): got %d, want 200", rec.Code)
	}
	rec := doRevRequest(e, http.MethodPost, "/api/public/v1/transactions/payments", token)
	if rec.Code != http.StatusServiceUnavailable || responseCode(t, rec) != ErrCodeRevocationStoreUnavailable {
		t.Errorf("POST payment: got %d %q, want 503 %s", rec.Code, responseCode(t, rec), ErrCodeRevocationStoreUnavailable)
	}
}

func TestRevocationCheckCanBeDisabled(t *testing.T) {
	store := &fakeRevocationStore{err: errors.New("down")}
	setupRevocationTest(t, store)
	t.Setenv("IAM_REVOCATION_CHECK_ENABLED", "false")
	e := newRevocationServer(nil)

	rec := doRevRequest(e, http.MethodPost, "/api/public/v1/transactions/payments", signRevTestToken(t, "service", time.Now()))
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d, want 200", rec.Code)
	}
}

// El token re-emitido por el middleware (humanos) conserva iat y exp del
// original, para que los servicios aguas abajo también apliquen la revocación.
func TestReissuedTokenKeepsOriginalIatAndExp(t *testing.T) {
	setupRevocationTest(t, &fakeRevocationStore{marks: map[string]int64{}})
	var forwarded string
	e := newRevocationServer(&forwarded)

	iat := time.Now().Add(-20 * time.Minute).Truncate(time.Second)
	rec := doRevRequest(e, http.MethodGet, "/api/public/v1/accounts", signRevTestToken(t, "human", iat))
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d (%s), want 200", rec.Code, rec.Body.String())
	}

	parsed, _, err := jwt.NewParser().ParseUnverified(forwarded[len("Bearer "):], jwt.MapClaims{})
	if err != nil {
		t.Fatalf("parse forwarded token: %v", err)
	}
	claims := parsed.Claims.(jwt.MapClaims)
	gotIat, _ := claims.GetIssuedAt()
	gotExp, _ := claims.GetExpirationTime()
	if gotIat == nil || gotIat.Unix() != iat.Unix() {
		t.Errorf("iat: got %v, want %d", gotIat, iat.Unix())
	}
	if gotExp == nil || gotExp.Unix() != iat.Add(30*time.Minute).Unix() {
		t.Errorf("exp: got %v, want %d", gotExp, iat.Add(30*time.Minute).Unix())
	}
	if idem, _ := claims["idempotency_key"].(string); idem != "idem-1" {
		t.Errorf("idempotency_key: got %q, want idem-1", idem)
	}
}

func TestWriteRevocationMarkSkipsExpiredWindow(t *testing.T) {
	store := &fakeRevocationStore{marks: map[string]int64{}}
	setupRevocationTest(t, store)
	key := RevocationUserKey(revTestSub)

	if err := WriteRevocationMark(context.Background(), key, time.Now().Add(-4*time.Hour), 3*time.Hour); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, ok := store.marks[key]; ok {
		t.Fatalf("expired mark must not be written")
	}
	since := time.Now()
	if err := WriteRevocationMark(context.Background(), key, since, 3*time.Hour); err != nil {
		t.Fatalf("write: %v", err)
	}
	if store.marks[key] != since.Unix() {
		t.Fatalf("mark: got %d, want %d", store.marks[key], since.Unix())
	}
}
