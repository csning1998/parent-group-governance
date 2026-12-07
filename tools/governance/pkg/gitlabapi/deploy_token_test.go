package gitlabapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestListProjectDeployTokens(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.EscapedPath() != "/api/v4/projects/example-group%2Fplatform-foundation/deploy_tokens" {
			t.Errorf("unexpected request: %s %s", r.Method, r.RequestURI)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Header.Get("PRIVATE-TOKEN") != "pat-secret" {
			t.Errorf("missing PRIVATE-TOKEN header")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"id":7,"name":"platform-foundation-package-reader","username":"gitlab+deploy-token-7","scopes":["read_package_registry"],"revoked":false,"expired":false}]`))
	}))
	defer srv.Close()

	client := New(srv.URL+"/api/v4", "pat-secret")
	got, err := client.ListProjectDeployTokens(context.Background(), "example-group/platform-foundation")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []ProjectDeployToken{{
		ID:       7,
		Name:     "platform-foundation-package-reader",
		Username: "gitlab+deploy-token-7",
		Scopes:   []string{"read_package_registry"},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestCreateProjectDeployToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.RequestURI != "/api/v4/projects/example-group%2Fplatform-foundation/deploy_tokens" {
			t.Errorf("unexpected request: %s %s", r.Method, r.RequestURI)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse form: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Form.Get("name") != "platform-foundation-package-reader" {
			t.Errorf("unexpected name: %q", r.Form.Get("name"))
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !reflect.DeepEqual(r.Form["scopes[]"], []string{"read_package_registry"}) {
			t.Errorf("unexpected scopes[]: %v", r.Form["scopes[]"])
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":8,"name":"platform-foundation-package-reader","username":"gitlab+deploy-token-8","token":"gldt-secret","scopes":["read_package_registry"]}`))
	}))
	defer srv.Close()

	client := New(srv.URL+"/api/v4", "pat-secret")
	got, err := client.CreateProjectDeployToken(context.Background(), "example-group/platform-foundation", ProjectDeployTokenRequest{
		Name:   "platform-foundation-package-reader",
		Scopes: []string{"read_package_registry"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Username != "gitlab+deploy-token-8" || got.Token != "gldt-secret" {
		t.Fatalf("unexpected token response: %+v", got)
	}
}

func TestListProjectDeployTokensPaginatesActiveOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("active") != "true" || q.Get("per_page") != "100" {
			t.Errorf("expected active=true&per_page=100, got %q", r.URL.RawQuery)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if q.Get("page") == "1" {
			w.Header().Set("X-Next-Page", "2")
			_, _ = w.Write([]byte(`[{"id":7,"name":"tok-1","username":"u1","scopes":["read_package_registry"]}]`))
			return
		}
		if q.Get("page") == "2" {
			_, _ = w.Write([]byte(`[{"id":8,"name":"tok-2","username":"u2","scopes":["read_package_registry"]}]`))
			return
		}
		t.Errorf("unexpected page %q", q.Get("page"))
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	client := New(srv.URL+"/api/v4", "pat-secret")
	got, err := client.ListProjectDeployTokens(context.Background(), "example-group/platform-foundation")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 || got[0].ID != 7 || got[1].ID != 8 {
		t.Fatalf("got %+v, want IDs [7, 8]", got)
	}
}
