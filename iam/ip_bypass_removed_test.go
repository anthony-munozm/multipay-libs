package iam

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/anthony-munozm/multipay-libs/logger"
	mpredis "github.com/anthony-munozm/multipay-libs/redis"
	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	goredis "github.com/redis/go-redis/v9"
	"go.uber.org/zap"
)

// These tests guard against the return of source-IP based authorization
// (former IAM_BYPASS_IPS). Authorization must depend only on verifiable
// credentials, never on X-Forwarded-For / X-Real-IP or the TCP peer.

const (
	testSigningKey = "test-signing-key"
	testIssuer     = "multipay-test"
	testAudience   = "multipay-test-aud"
	testPerm       = "admin.settings.manage"
)

func setupIAMTestEnv(t *testing.T) {
	t.Helper()
	if logger.Logger == nil {
		logger.Logger = zap.NewNop()
	}
	if mpredis.Rdb == nil {
		// Unreachable Redis: errormap falls back to its default message and
		// IsPermissionSensitive returns false, without a real Redis server.
		mpredis.Rdb = goredis.NewClient(&goredis.Options{
			Addr:        "127.0.0.1:1",
			DialTimeout: 50 * time.Millisecond,
			MaxRetries:  -1,
		})
	}
	t.Setenv("JWT_REQUIRED", "true")
	t.Setenv("IAM_JWT_SIGNING_KEY", testSigningKey)
	t.Setenv("IAM_JWT_ISSUER", testIssuer)
	t.Setenv("IAM_JWT_AUDIENCE", testAudience)
	t.Setenv("GOOGLE_OIDC_ENABLED", "false")
	// Even if a stale env var is still deployed, it must have no effect.
	t.Setenv("IAM_BYPASS_IPS", "10.14.3.6,172.24.35.0/24,172.24.36.0/24,203.0.113.7")
	// Healthy revocation store with no marks: these tests are about the IP bypass, and an
	// unreachable store makes the revocation check fail closed (503) on writes.
	t.Setenv("IAM_REVOCATION_CHECK_ENABLED", "")
	SetRevocationStore(&fakeRevocationStore{marks: map[string]int64{}})
	t.Cleanup(func() { SetRevocationStore(nil) })
}

func signTestToken(t *testing.T, scopes []string) string {
	t.Helper()
	claims := jwt.MapClaims{
		"sub":          "svc-test",
		"subject_kind": "service",
		"user_type":    "service_account",
		"country_code": "CR",
		"scopes":       scopes,
		"iss":          testIssuer,
		"aud":          testAudience,
		"iat":          time.Now().Unix(),
		"exp":          time.Now().Add(5 * time.Minute).Unix(),
	}
	s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(testSigningKey))
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return s
}

func newProtectedServer() *echo.Echo {
	e := echo.New()
	ok := func(c echo.Context) error { return c.String(http.StatusOK, "ok") }
	api := e.Group("/api/admin")
	api.Use(IAMAuthMiddleware)
	api.POST("/settings/redis/build", ok, RequirePermDB(testPerm))
	api.GET("/protected", ok, RequirePermDB(testPerm))
	return e
}

func doRequest(e *echo.Echo, method, path string, headers map[string]string, remoteAddr string) int {
	req := httptest.NewRequest(method, path, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	}
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	return rec.Code
}

// Criterion 3: no valid credentials -> 401, whatever IP headers are sent.
func TestNoCredentialsIsUnauthorizedRegardlessOfSourceIP(t *testing.T) {
	setupIAMTestEnv(t)
	e := newProtectedServer()

	ipHeaders := []map[string]string{
		{},
		{"X-Forwarded-For": "10.14.3.6"},
		{"X-Forwarded-For": "172.24.35.10, 34.1.2.3"},
		{"X-Real-IP": "172.24.36.20"},
		{"X-Forwarded-For": "203.0.113.7", "X-Real-IP": "203.0.113.7"},
	}
	for _, path := range []string{"/api/admin/protected", "/api/admin/settings/redis/build"} {
		for _, h := range ipHeaders {
			method := http.MethodGet
			if path == "/api/admin/settings/redis/build" {
				method = http.MethodPost
			}
			// Also try with a TCP peer inside a formerly trusted range.
			for _, remote := range []string{"", "10.14.3.6:5555", "172.24.35.4:443"} {
				if code := doRequest(e, method, path, h, remote); code != http.StatusUnauthorized {
					t.Errorf("%s %s headers=%v remote=%q: got %d, want 401", method, path, h, remote, code)
				}
			}
		}
	}
}

func TestInvalidTokenIsUnauthorizedEvenFromFormerBypassIP(t *testing.T) {
	setupIAMTestEnv(t)
	e := newProtectedServer()

	forged, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": "x", "subject_kind": "service", "iss": testIssuer, "aud": testAudience,
		"scopes": []string{testPerm}, "exp": time.Now().Add(time.Minute).Unix(),
	}).SignedString([]byte("wrong-key"))

	code := doRequest(e, http.MethodGet, "/api/admin/protected", map[string]string{
		"Authorization":   "Bearer " + forged,
		"X-Forwarded-For": "10.14.3.6",
	}, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("got %d, want 401", code)
	}
}

// Criterion 4: valid credentials without the required permission -> 403.
func TestValidCredentialsWithoutPermissionIsForbidden(t *testing.T) {
	setupIAMTestEnv(t)
	e := newProtectedServer()
	token := signTestToken(t, []string{"some.other.permission"})

	for _, h := range []map[string]string{
		{"Authorization": "Bearer " + token},
		{"Authorization": "Bearer " + token, "X-Forwarded-For": "10.14.3.6"},
		{"Authorization": "Bearer " + token, "X-Real-IP": "172.24.35.9"},
	} {
		if code := doRequest(e, http.MethodGet, "/api/admin/protected", h, ""); code != http.StatusForbidden {
			t.Errorf("protected headers=%v: got %d, want 403", h, code)
		}
		if code := doRequest(e, http.MethodPost, "/api/admin/settings/redis/build", h, ""); code != http.StatusForbidden {
			t.Errorf("redis/build headers=%v: got %d, want 403", h, code)
		}
	}
}

// Criterion 5 (positive side): redis/build is reachable only with a valid token and the permission.
func TestValidCredentialsWithPermissionIsAllowed(t *testing.T) {
	setupIAMTestEnv(t)
	e := newProtectedServer()
	token := signTestToken(t, []string{testPerm})

	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/admin/protected"},
		{http.MethodPost, "/api/admin/settings/redis/build"},
	} {
		code := doRequest(e, tc.method, tc.path, map[string]string{"Authorization": "Bearer " + token}, "")
		if code != http.StatusOK {
			t.Errorf("%s %s: got %d, want 200", tc.method, tc.path, code)
		}
	}
}

// RequirePermDB used on its own (no IAMAuthMiddleware in front) must not let
// a request through based on IP.
func TestRequirePermDBWithoutClaimsIsUnauthorizedFromFormerBypassIP(t *testing.T) {
	setupIAMTestEnv(t)
	e := echo.New()
	e.GET("/x", func(c echo.Context) error { return c.String(http.StatusOK, "ok") }, RequirePermDB(testPerm))

	code := doRequest(e, http.MethodGet, "/x", map[string]string{"X-Forwarded-For": "10.14.3.6"}, "10.14.3.6:1234")
	if code != http.StatusUnauthorized {
		t.Fatalf("got %d, want 401", code)
	}
}
