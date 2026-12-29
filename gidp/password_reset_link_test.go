package gidp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/oauth2"
)

func newLinkTestClient(t *testing.T, tenantID, urlTemplate string, handler http.HandlerFunc) *GIDPClient {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	c := NewGIDPClient("my-project", "my-key", srv.URL, tenantID, 5, true, urlTemplate)
	c.tokenSource = oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "tok"})
	return c
}

const testOobLink = "https://my-project.firebaseapp.com/__/auth/action?mode=resetPassword&oobCode=a-b_c&apiKey=k&lang=en"

func respondLink(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode(map[string]string{"email": "a@b.com", "oobLink": testOobLink})
}

func TestCreatePasswordResetLinkAsksForLinkOnly(t *testing.T) {
	var path, auth, rawQuery string
	var body map[string]interface{}
	c := newLinkTestClient(t, "", "", func(w http.ResponseWriter, r *http.Request) {
		path, auth, rawQuery = r.URL.Path, r.Header.Get("Authorization"), r.URL.RawQuery
		_ = json.NewDecoder(r.Body).Decode(&body)
		respondLink(w, r)
	})

	resp, err := c.CreatePasswordResetLink("a@b.com", "es")
	if err != nil {
		t.Fatal(err)
	}
	if path != "/projects/my-project/accounts:sendOobCode" || auth != "Bearer tok" || rawQuery != "" {
		t.Fatalf("unexpected request path=%q auth=%q query=%q", path, auth, rawQuery)
	}
	// Sin returnOobLink Google enviaría su propio correo.
	if body["returnOobLink"] != true || body["requestType"] != "PASSWORD_RESET" {
		t.Fatalf("unexpected body: %v", body)
	}
	u, _ := url.Parse(resp.Link)
	if u.Query().Get("lang") != "es" || u.Query().Get("oobCode") != "a-b_c" || resp.OobCode != "a-b_c" {
		t.Fatalf("unexpected link: %+v", resp)
	}
}

func TestCreatePasswordResetLinkTenantPath(t *testing.T) {
	var path string
	c := newLinkTestClient(t, "ten-1", "", func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		respondLink(w, r)
	})
	if _, err := c.CreatePasswordResetLink("a@b.com", ""); err != nil {
		t.Fatal(err)
	}
	if path != "/projects/my-project/tenants/ten-1/accounts:sendOobCode" {
		t.Fatalf("unexpected path %q", path)
	}
}

func TestCreatePasswordResetLinkTemplate(t *testing.T) {
	c := newLinkTestClient(t, "", "https://app.example.com/reset?oobCode=%s", respondLink)
	resp, err := c.CreatePasswordResetLink("a@b.com", "es")
	if err != nil || resp.Link != "https://app.example.com/reset?oobCode=a-b_c" {
		t.Fatalf("resp=%+v err=%v", resp, err)
	}

	// El endpoint de API no se puede abrir desde un correo: se conserva el link de Google.
	c = newLinkTestClient(t, "", "https://identitytoolkit.googleapis.com/v1/accounts:resetPassword?key=API_KEY&oobCode=%s", respondLink)
	resp, err = c.CreatePasswordResetLink("a@b.com", "es")
	if err != nil || !strings.HasPrefix(resp.Link, "https://my-project.firebaseapp.com/") {
		t.Fatalf("resp=%+v err=%v", resp, err)
	}
}

func TestCreatePasswordResetLinkErrors(t *testing.T) {
	c := newLinkTestClient(t, "", "", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":403,"message":"PERMISSION_DENIED"}}`))
	})
	if _, err := c.CreatePasswordResetLink("a@b.com", "es"); err == nil || !strings.Contains(err.Error(), "PERMISSION_DENIED") {
		t.Fatalf("expected permission error, got %v", err)
	}

	c = newLinkTestClient(t, "", "", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"email":"a@b.com"}`))
	})
	if _, err := c.CreatePasswordResetLink("a@b.com", "es"); err == nil {
		t.Fatal("expected error when the link is missing")
	}
}
