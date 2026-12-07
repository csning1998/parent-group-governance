// Package gitlabapi provides an HTTP client for GitLab CI/CD variable endpoints.
package gitlabapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ErrNotFound marks a GitLab response with status 404.
var ErrNotFound = errors.New("gitlabapi: resource not found")

const (
	groupsPathPrefix    = "groups/"
	projectsPathPrefix  = "projects/"
	variablesPathSuffix = "/variables"
	maxDeployTokenPages = 100
)

// Client authenticates every request with one personal access token.
type Client struct {
	baseURL string
	token   string
	http    *http.Client
}

// Variable represents a GitLab CI/CD variable alongside storage and visibility attributes.
type Variable struct {
	Key       string
	Value     string
	Masked    bool
	Hidden    bool
	Raw       bool
	Protected bool
}

// New returns a Client for the REST API at baseURL, for example https://gitlab.com/api/v4.
func New(baseURL, token string) *Client {
	return &Client{
		baseURL: strings.TrimSuffix(baseURL, "/"),
		token:   token,
		http:    &http.Client{Timeout: 30 * time.Second},
	}
}

// UpsertGroupVariable creates or updates a CI/CD variable within the specified group.
func (c *Client) UpsertGroupVariable(ctx context.Context, groupID string, v Variable) error {
	return c.upsertVariable(ctx, groupsPathPrefix+url.PathEscape(groupID)+variablesPathSuffix, v)
}

// UpsertProjectVariable creates or updates a project CI/CD variable at projectPath.
func (c *Client) UpsertProjectVariable(ctx context.Context, projectPath string, v Variable) error {
	return c.upsertVariable(ctx, projectsPathPrefix+url.PathEscape(projectPath)+variablesPathSuffix, v)
}

// HasProject reports whether the token can access projectPath. A 404 response returns false without an error.
func (c *Client) HasProject(ctx context.Context, projectPath string) (bool, error) {
	err := c.send(ctx, http.MethodGet, projectsPathPrefix+url.PathEscape(projectPath), nil, nil)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// HasGroupVariable reports whether key exists in the specified group's CI/CD variables. A 404 response returns false without an error.
func (c *Client) HasGroupVariable(ctx context.Context, groupID, key string) (bool, error) {
	err := c.send(ctx, http.MethodGet, groupsPathPrefix+url.PathEscape(groupID)+variablesPathSuffix+"/"+url.PathEscape(key), nil, nil)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// HasProjectVariable reports whether key exists in the specified project's CI/CD variables. A 404 response returns false without an error.
func (c *Client) HasProjectVariable(ctx context.Context, projectPath, key string) (bool, error) {
	err := c.send(ctx, http.MethodGet, projectsPathPrefix+url.PathEscape(projectPath)+variablesPathSuffix+"/"+url.PathEscape(key), nil, nil)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// GroupRunner defines registration parameters of a GitLab group runner.
type GroupRunner struct {
	GroupID     string
	Description string
	TagList     []string
	Locked      bool
	RunUntagged bool
}

// CreatedRunner represents registration credentials of a newly provisioned runner.
type CreatedRunner struct {
	ID    int    `json:"id"`
	Token string `json:"token"`
}

// CreateGroupRunner provisions a group runner linked to the token owner.
func (c *Client) CreateGroupRunner(ctx context.Context, r GroupRunner) (CreatedRunner, error) {
	form := url.Values{}
	form.Set("runner_type", "group_type")
	form.Set("group_id", r.GroupID)
	form.Set("description", r.Description)
	form.Set("tag_list", strings.Join(r.TagList, ","))
	form.Set("locked", strconv.FormatBool(r.Locked))
	form.Set("run_untagged", strconv.FormatBool(r.RunUntagged))
	var created CreatedRunner
	if err := c.send(ctx, http.MethodPost, "user/runners", form, &created); err != nil {
		return CreatedRunner{}, err
	}
	if created.Token == "" {
		return CreatedRunner{}, fmt.Errorf("gitlabapi: runner %d returned no token", created.ID)
	}
	return created, nil
}

// ProjectDeployTokenRequest defines creation parameters for a GitLab project deploy token.
type ProjectDeployTokenRequest struct {
	Name   string
	Scopes []string
}

// ProjectDeployToken represents a GitLab project deploy token returned by the REST API.
type ProjectDeployToken struct {
	ID       int      `json:"id"`
	Name     string   `json:"name"`
	Username string   `json:"username"`
	Token    string   `json:"token"`
	Scopes   []string `json:"scopes"`
	Revoked  bool     `json:"revoked"`
	Expired  bool     `json:"expired"`
}

// ListProjectDeployTokens lists active deploy tokens configured on projectPath across all pages.
func (c *Client) ListProjectDeployTokens(ctx context.Context, projectPath string) ([]ProjectDeployToken, error) {
	var all []ProjectDeployToken
	baseEndpoint := projectsPathPrefix + url.PathEscape(projectPath) + "/deploy_tokens"
	page := "1"
	for range maxDeployTokenPages {
		var batch []ProjectDeployToken
		endpoint := fmt.Sprintf("%s?active=true&per_page=100&page=%s", baseEndpoint, url.QueryEscape(page))
		headers, err := c.sendWithHeaders(ctx, http.MethodGet, endpoint, nil, &batch)
		if err != nil {
			return nil, err
		}
		all = append(all, batch...)
		nextPage := strings.TrimSpace(headers.Get("X-Next-Page"))
		if nextPage == "" || nextPage == "0" {
			return all, nil
		}
		page = nextPage
	}
	return nil, fmt.Errorf("gitlabapi: deploy tokens pagination exceeded %d pages for %s", maxDeployTokenPages, projectPath)
}

// CreateProjectDeployToken creates a deploy token on projectPath with the requested name and scopes.
func (c *Client) CreateProjectDeployToken(ctx context.Context, projectPath string, req ProjectDeployTokenRequest) (ProjectDeployToken, error) {
	form := url.Values{}
	form.Set("name", req.Name)
	for _, scope := range req.Scopes {
		form.Add("scopes[]", scope)
	}
	var created ProjectDeployToken
	endpoint := projectsPathPrefix + url.PathEscape(projectPath) + "/deploy_tokens"
	if err := c.send(ctx, http.MethodPost, endpoint, form, &created); err != nil {
		return ProjectDeployToken{}, err
	}
	if created.Username == "" || created.Token == "" {
		return ProjectDeployToken{}, fmt.Errorf("gitlabapi: deploy token %q on %s returned incomplete credentials", req.Name, projectPath)
	}
	return created, nil
}

// upsertVariable sets masked_and_hidden only on creation because GitLab rejects hidden updates via PUT.
func (c *Client) upsertVariable(ctx context.Context, collection string, v Variable) error {
	form := url.Values{}
	form.Set("value", v.Value)
	form.Set("raw", strconv.FormatBool(v.Raw))
	form.Set("protected", strconv.FormatBool(v.Protected))
	form.Set("masked", strconv.FormatBool(v.Masked))
	err := c.send(ctx, http.MethodPut, collection+"/"+url.PathEscape(v.Key), form, nil)
	if !errors.Is(err, ErrNotFound) {
		return err
	}
	form.Set("key", v.Key)
	if v.Hidden {
		form.Del("masked")
		form.Set("masked_and_hidden", "true")
	}
	return c.send(ctx, http.MethodPost, collection, form, nil)
}

// send omits form payloads and raw response decode errors from diagnostics to prevent credential disclosure.
func (c *Client) send(ctx context.Context, method, path string, form url.Values, out any) error {
	_, err := c.sendWithHeaders(ctx, method, path, form, out)
	return err
}

func (c *Client) sendWithHeaders(ctx context.Context, method, path string, form url.Values, out any) (http.Header, error) {
	endpoint := c.baseURL + "/" + path
	req, err := http.NewRequestWithContext(ctx, method, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("gitlabapi: build %s %s: %w", method, endpoint, err)
	}
	req.Header.Set("PRIVATE-TOKEN", c.token)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gitlabapi: %s %s: %w", method, endpoint, err)
	}
	// Close failure is secondary after reading the response.
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%w: %s %s", ErrNotFound, method, endpoint)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Body read failure is ignored because the HTTP status code already captures the error.
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("gitlabapi: %s %s returned %d: %s", method, endpoint, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if out == nil {
		return resp.Header, nil
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return nil, fmt.Errorf("gitlabapi: decode the response of %s %s", method, endpoint)
	}
	return resp.Header, nil
}
