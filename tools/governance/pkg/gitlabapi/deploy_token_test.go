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
		if r.Method != http.MethodGet || r.RequestURI != "/api/v4/projects/example-group%2Fplatform-foundation/deploy_tokens" {
			t.Fatalf("unexpected request: %s %s", r.Method, r.RequestURI)
		}
		if r.Header.Get("PRIVATE-TOKEN") != "pat-secret" {
			t.Fatalf("missing PRIVATE-TOKEN header")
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
			t.Fatalf("unexpected request: %s %s", r.Method, r.RequestURI)
		}
		if err := r.ParseForm(); err != nil {
			t.Fatalf("parse form: %v", err)
		}
		if r.Form.Get("name") != "platform-foundation-package-reader" {
			t.Fatalf("unexpected name: %q", r.Form.Get("name"))
		}
		if !reflect.DeepEqual(r.Form["scopes[]"], []string{"read_package_registry"}) {
			t.Fatalf("unexpected scopes[]: %v", r.Form["scopes[]"])
		}
		w.WriteHeader(http.StatusCreated)
		w.Header().Set("Content-Type", "application/json")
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
