// SPDX-FileCopyrightText: SUSE LLC
// SPDX-License-Identifier: GPL-3.0-or-later

//nolint:lll
package server_test

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	openapi2mcp "github.com/evcc-io/openapi-mcp"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/trento-project/mcp-server/internal/server"
	"github.com/trento-project/mcp-server/internal/utils"
)

//nolint:dupl,goconst
func TestStartSSEServer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		headerName  string
		expectError bool
		checkPath   string
	}{
		{
			name:       "successful SSE server start",
			headerName: "X-API-Key",
			checkPath:  "/sse",
		},
		{
			name:       "SSE server with different header name",
			headerName: "X-Custom-Auth",
			checkPath:  "/sse",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			srv := server.CreateMCPServer(ctx, &server.ServeOptions{Name: "test", Version: "v1"})
			port := getAvailablePort(t)
			listenAddr := fmt.Sprintf(":%d", port)
			checkURL := (&url.URL{Scheme: utils.HTTPScheme, Host: fmt.Sprintf("localhost:%d", port), Path: tt.checkPath}).String()

			testServerShutdown(t, cancel, func() error {
				serverErrChan := make(chan error, 1)

				sseServer, err := server.StartSSEServer(ctx, srv, listenAddr, tt.headerName, serverErrChan)
				if err != nil {
					return err
				}

				return waitForShutdownSingle(ctx, t, sseServer, serverErrChan)
			}, checkURL, "TestStartSSEServer timed out waiting for shutdown")
		})
	}
}

//nolint:dupl,goconst
func TestStartStreamableHTTPServer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		headerName  string
		stateless   bool
		expectError bool
		checkPath   string
	}{
		{
			name:       "successful streamable server start",
			headerName: "X-API-Key",
			checkPath:  "/mcp",
		},
		{
			name:       "streamable server with different header name",
			headerName: "X-Custom-Auth",
			checkPath:  "/mcp",
		},
		{
			name:       "successful stateless streamable server start",
			headerName: "X-API-Key",
			stateless:  true,
			checkPath:  "/mcp",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			srv := server.CreateMCPServer(ctx, &server.ServeOptions{Name: "test", Version: "v1"})
			port := getAvailablePort(t)
			listenAddr := fmt.Sprintf(":%d", port)
			checkURL := (&url.URL{Scheme: utils.HTTPScheme, Host: fmt.Sprintf("localhost:%d", port), Path: tt.checkPath}).String()

			testServerShutdown(t, cancel, func() error {
				serverErrChan := make(chan error, 1)

				streamableServer, err := server.StartStreamableHTTPServer(ctx, srv, listenAddr, tt.headerName, tt.stateless, serverErrChan)
				if err != nil {
					return err
				}

				return waitForShutdownSingle(ctx, t, streamableServer, serverErrChan)
			}, checkURL, "TestStartStreamableHTTPServer timed out waiting for shutdown")
		})
	}
}

func TestStatelessStreamableHTTPServerRejectsGetAndDelete(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	srv := server.CreateMCPServer(ctx, &server.ServeOptions{Name: "test", Version: "v1"})
	port := getAvailablePort(t)
	listenAddr := fmt.Sprintf(":%d", port)
	mcpURL := (&url.URL{Scheme: utils.HTTPScheme, Host: fmt.Sprintf("localhost:%d", port), Path: "/mcp"}).String()

	streamableServer, err := server.StartStreamableHTTPServer(ctx, srv, listenAddr, "Authorization", true, make(chan error, 1))
	require.NoError(t, err)

	defer func() {
		cancel()
		_ = streamableServer.Shutdown(context.Background()) //nolint:usetesting
	}()

	require.Eventually(t, func() bool {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, mcpURL, nil)
		if reqErr != nil {
			return false
		}

		resp, doErr := http.DefaultClient.Do(req)
		if doErr != nil {
			return false
		}
		defer resp.Body.Close() //nolint:errcheck

		return true
	}, 2*time.Second, 50*time.Millisecond, "stateless streamable server did not start in time")

	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		req, reqErr := http.NewRequestWithContext(ctx, method, mcpURL, nil)
		require.NoError(t, reqErr)

		resp, doErr := http.DefaultClient.Do(req)
		require.NoError(t, doErr)

		assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode, "method %s should be rejected in stateless mode", method)
		assert.Empty(t, resp.Header.Get("Mcp-Session-Id"), "stateless mode must never issue a session id")

		require.NoError(t, resp.Body.Close())
	}
}

func TestStartServer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		transport     utils.TransportType
		handlerFunc   func() http.Handler
		expectStartup bool
	}{
		{
			name:      "start server with basic handler",
			transport: utils.TransportStreamable,
			handlerFunc: func() http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusOK)
					_, err := w.Write([]byte("OK"))
					assert.NoError(t, err)
				})
			},
			expectStartup: true,
		},
		{
			name:      "start server with SSE transport",
			transport: utils.TransportSSE,
			handlerFunc: func() http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusOK)
					_, err := w.Write([]byte("SSE OK"))
					assert.NoError(t, err)
				})
			},
			expectStartup: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			port := getAvailablePort(t)
			listenAddr := fmt.Sprintf(":%d", port)
			checkURL := (&url.URL{Scheme: utils.HTTPScheme, Host: fmt.Sprintf("localhost:%d", port)}).String()

			testServerShutdown(t, cancel, func() error {
				serverErrChan := make(chan error, 1)
				httpServer := server.StartServer(ctx, listenAddr, tt.handlerFunc(), tt.transport, serverErrChan)

				return waitForShutdownSingle(ctx, t, httpServer, serverErrChan)
			}, checkURL, "TestStartServer timed out waiting for shutdown")
		})
	}
}

func TestWithLogger(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		loggerName  string
		expectPanic bool
	}{
		{
			name:       "creates middleware with default logger",
			loggerName: "test-logger",
		},
		{
			name:       "creates middleware with different logger",
			loggerName: "another-logger",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Create logger middleware
			logger := slog.Default()
			middleware := server.WithLogger(logger)

			// Verify that the middleware function is created successfully
			require.NotNil(t, middleware, "middleware should not be nil")

			// Verify that it returns a MethodHandler function
			assert.IsType(t, mcp.MethodHandler(nil), middleware(nil))
		})
	}
}

const testBearerToken = "some-bearer-token"

func TestWithStatelessAuthMiddleware(t *testing.T) {
	// Not parallel: asserts on the process-global BEARER_TOKEN env var.
	originalToken, hadOriginal := os.LookupEnv(server.BearerTokenEnv)

	t.Cleanup(func() {
		if hadOriginal {
			require.NoError(t, os.Setenv(server.BearerTokenEnv, originalToken))
		} else {
			require.NoError(t, os.Unsetenv(server.BearerTokenEnv))
		}
	})

	tests := []struct {
		name          string
		method        string
		token         string
		expectEnvSet  bool
		expectedValue string
	}{
		{
			name:          "injects the token from context on tools/call",
			method:        server.MethodCallTool,
			token:         testBearerToken,
			expectEnvSet:  true,
			expectedValue: testBearerToken,
		},
		{
			name:         "continues without auth when context has no token",
			method:       server.MethodCallTool,
			token:        "",
			expectEnvSet: false,
		},
		{
			name:         "does not touch the env for non tools/call methods",
			method:       "tools/list",
			token:        testBearerToken,
			expectEnvSet: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.NoError(t, os.Unsetenv(server.BearerTokenEnv))

			ctx := t.Context()
			if tt.token != "" {
				ctx = context.WithValue(ctx, server.SessionBearerTokenKey, tt.token)
			}

			var observedEnv string

			next := func(_ context.Context, _ string, _ mcp.Request) (mcp.Result, error) {
				observedEnv = os.Getenv(server.BearerTokenEnv)

				return nil, nil //nolint:nilnil
			}

			middleware := server.WithStatelessAuthMiddleware()
			_, err := middleware(next)(ctx, tt.method, nil)
			require.NoError(t, err)

			if tt.expectEnvSet {
				assert.Equal(t, tt.expectedValue, observedEnv)
			} else {
				assert.Empty(t, observedEnv)
			}

			// The env var must always be restored after the call completes.
			_, stillSet := os.LookupEnv(server.BearerTokenEnv)
			assert.False(t, stillSet, "BEARER_TOKEN must not leak after middleware execution")
		})
	}
}

// TestWithAuthMiddlewareLegacySessionCaching exercises the legacy (opt-in via --stateful) auth flow
// end-to-end over real HTTP: the bearer token is only sent once, on 'initialize', and must be
// replayed by the server on a later 'tools/call' within the same Mcp-Session-Id - without the
// client resending the header. This is the behavior withStatelessAuthMiddleware intentionally
// does NOT provide (see TestWithStatelessAuthMiddleware and
// TestStatelessStreamableHTTPServerRejectsGetAndDelete).
//
//nolint:paralleltest
func TestWithAuthMiddlewareLegacySessionCaching(t *testing.T) {
	// Not parallel: asserts on the process-global BEARER_TOKEN env var.
	originalToken, hadOriginal := os.LookupEnv(server.BearerTokenEnv)

	t.Cleanup(func() {
		if hadOriginal {
			require.NoError(t, os.Setenv(server.BearerTokenEnv, originalToken))
		} else {
			require.NoError(t, os.Unsetenv(server.BearerTokenEnv))
		}
	})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	srv := server.CreateMCPServer(ctx, &server.ServeOptions{Name: "test", Version: "v1", Stateful: true})

	var (
		mu             sync.Mutex
		observedTokens []string
	)

	mcp.AddTool(srv, &mcp.Tool{Name: "echo_token", Description: "records the current bearer token env var"},
		func(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
			mu.Lock()
			observedTokens = append(observedTokens, os.Getenv(server.BearerTokenEnv))
			mu.Unlock()

			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil, nil
		})

	port := getAvailablePort(t)
	listenAddr := fmt.Sprintf(":%d", port)
	mcpURL := (&url.URL{Scheme: utils.HTTPScheme, Host: fmt.Sprintf("localhost:%d", port), Path: "/mcp"}).String()

	streamableServer, err := server.StartStreamableHTTPServer(
		ctx, srv, listenAddr, "Authorization", false, make(chan error, 1),
	)
	require.NoError(t, err)

	defer func() {
		cancel()
		_ = streamableServer.Shutdown(context.Background()) //nolint:usetesting
	}()

	post := func(body string, headers map[string]string) *http.Response {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, mcpURL, strings.NewReader(body))
		require.NoError(t, reqErr)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")

		for k, v := range headers {
			req.Header.Set(k, v)
		}

		resp, doErr := http.DefaultClient.Do(req)
		require.NoError(t, doErr)

		return resp
	}

	// 'initialize' carries the auth header - this is the only time the client sends it.
	initResp := post(
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25",`+
			`"capabilities":{},"clientInfo":{"name":"test-client","version":"1.0"}}}`,
		map[string]string{"Authorization": "Bearer " + testBearerToken},
	)
	require.Equal(t, http.StatusOK, initResp.StatusCode)

	sessionID := initResp.Header.Get("Mcp-Session-Id")
	require.NotEmpty(t, sessionID, "stateful mode must issue a session id")
	require.NoError(t, initResp.Body.Close())

	notifyResp := post(
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		map[string]string{"Mcp-Session-Id": sessionID},
	)
	require.NoError(t, notifyResp.Body.Close())

	// 'tools/call' does NOT resend the Authorization header - only the session id.
	callResp := post(
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo_token","arguments":{}}}`,
		map[string]string{"Mcp-Session-Id": sessionID},
	)
	require.Equal(t, http.StatusOK, callResp.StatusCode)
	require.NoError(t, callResp.Body.Close())

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, observedTokens, 1)
	assert.Equal(t, "Bearer "+testBearerToken, observedTokens[0],
		"the token cached from 'initialize' must be replayed on 'tools/call' even without resending the header")
}

//nolint:goconst
func TestCreateMCPServer(t *testing.T) {
	t.Parallel()

	serveOpts := &server.ServeOptions{
		Name:    "test-server",
		Version: "1.0.0",
	}

	// The function under test
	srv := server.CreateMCPServer(t.Context(), serveOpts)
	require.NotNil(t, srv, "Expected a non-nil MCP server, got nil")

	// Connect server and client over an in-memory transport using the official go-sdk client
	clientTransport, serverTransport := mcp.NewInMemoryTransports()

	// Connect the server side first so it is ready to accept the client initialize
	_, err := srv.Connect(t.Context(), serverTransport, nil)
	require.NoError(t, err, "failed to connect server")

	// Create the client implementation and connect
	clientImpl := &mcp.Implementation{Name: "test-client", Version: "0.1.0"}
	client := mcp.NewClient(clientImpl, nil)
	cs, err := client.Connect(t.Context(), clientTransport, nil)
	require.NoError(t, err, "failed to connect client")

	defer func() { _ = cs.Close() }()

	ctxWithTimeout, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	tools, err := cs.ListTools(ctxWithTimeout, nil)
	require.NoError(t, err)
	assert.Empty(t, tools.Tools)
}

//nolint:goconst
func TestHandleToolsRegistration(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		oasContent       string
		tagFilter        []string
		expectErr        bool
		errContains      string
		expectedTools    []string
		notExpectedTools []string
	}{
		{
			name: "should register tools with MCP tag",
			oasContent: `{
				"openapi": "3.0.0", "info": {"title": "API", "version": "1.0"},
				"paths": {
					"/test": {"get": {"operationId": "getTest", "tags": ["MCP"], "responses": {"200": {"description": "OK"}}}}
				}
			}`,
			tagFilter:     []string{"MCP"},
			expectErr:     false,
			expectedTools: []string{"getTest", "info"},
		},
		{
			name: "should not register tools without MCP tag if filtered",
			oasContent: `{
				"openapi": "3.0.0", "info": {"title": "API", "version": "1.0"},
				"paths": {
					"/test": {"get": {"operationId": "getTest", "tags": ["Other"], "responses": {"200": {"description": "OK"}}}}
				}
			}`,
			tagFilter:        []string{"MCP"},
			expectErr:        false,
			expectedTools:    []string{"info"},
			notExpectedTools: []string{"getTest"},
		},
		{
			name: "should register tools with custom tag",
			oasContent: `{
				"openapi": "3.0.0", "info": {"title": "API", "version": "1.0"},
				"paths": {
					"/test": {"get": {"operationId": "getTest", "tags": ["Custom"], "responses": {"200": {"description": "OK"}}}}
				}
			}`,
			tagFilter:     []string{"Custom"},
			expectErr:     false,
			expectedTools: []string{"getTest", "info"},
		},
		{
			name: "should handle multiple tags",
			oasContent: `{
				"openapi": "3.0.0", "info": {"title": "API", "version": "1.0"},
				"paths": {
					"/test1": {"get": {"operationId": "getTest1", "tags": ["A"], "responses": {"200": {"description": "OK"}}}},
					"/test2": {"get": {"operationId": "getTest2", "tags": ["B"], "responses": {"200": {"description": "OK"}}}},
					"/test3": {"get": {"operationId": "getTest3", "tags": ["C"], "responses": {"200": {"description": "OK"}}}}
				}
			}`,
			tagFilter:        []string{"A", "C"},
			expectErr:        false,
			expectedTools:    []string{"getTest1", "getTest3", "info"},
			notExpectedTools: []string{"getTest2"},
		},
		{
			name:        "should return error for invalid OAS file",
			oasContent:  `{ "openapi": "3.0.0", "info": { ... }`, // malformed JSON
			tagFilter:   []string{"MCP"},
			expectErr:   true,
			errContains: "failed to read the API spec",
		},
		{
			name: "should format operation names correctly",
			oasContent: `{
				"openapi": "3.0.0", "info": {"title": "API", "version": "1.0"},
				"paths": {
					"/test1": {"get": {"operationId": "TrentoWeb.V1.SomeController.action", "tags": ["MCP"], "responses": {"200": {"description": "OK"}}}},
					"/test2": {"get": {"operationId": "WandaWeb_V2_Another_action", "tags": ["MCP"], "responses": {"200": {"description": "OK"}}}},
					"/test3": {"get": {"operationId": "NoPrefixControllerAction", "tags": ["MCP"], "responses": {"200": {"description": "OK"}}}}
				}
			}`,
			tagFilter:     []string{"MCP"},
			expectErr:     false,
			expectedTools: []string{"Some_action", "Another_action", "NoPrefixAction", "info"},
		},
		{
			name: "should overwrite server URL if present",
			oasContent: `{
				"openapi": "3.0.0", "info": {"title": "API", "version": "1.0"},
				"servers": [{"url": "http://original.url"}],
				"paths": {
					"/test": {"get": {"operationId": "getTest", "tags": ["MCP"], "responses": {"200": {"description": "OK"}}}}
				}
			}`,
			tagFilter: []string{"MCP"},
			expectErr: false,
		},
		{
			name: "should include ops when any tag intersects (multiple tags & filters)",
			oasContent: `{
				"openapi": "3.0.0", "info": {"title": "API", "version": "1.0"},
				"paths": {
					"/alpha": {"get": {"operationId": "alphaBetaOp", "tags": ["Alpha", "Beta"], "responses": {"200": {"description": "OK"}}}},
					"/gamma": {"get": {"operationId": "gammaOp", "tags": ["Gamma"], "responses": {"200": {"description": "OK"}}}}
				}
			}`,
			tagFilter:        []string{"Beta", "Delta"},
			expectErr:        false,
			expectedTools:    []string{"alphaBetaOp", "info"},
			notExpectedTools: []string{"gammaOp"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel() // Run sub-tests in parallel

			srv := server.CreateMCPServer(t.Context(), &server.ServeOptions{Name: "test", Version: "v1"})

			// Create a temporary OAS file for each test case
			tmpFile := createTempOASFile(t, tt.oasContent)

			serveOpts := &server.ServeOptions{
				OASPath:   []string{tmpFile},
				TrentoURL: "http://trento.test",
				TagFilter: tt.tagFilter,
			}

			// execute
			_, tools, err := server.HandleToolsRegistration(t.Context(), srv, serveOpts)

			// assert
			if tt.expectErr {
				require.Error(t, err)

				if tt.errContains != "" {
					assert.Contains(t, err.Error(), tt.errContains)
				}
			} else {
				require.NoError(t, err)
				require.NotNil(t, tools)

				for _, expectedTool := range tt.expectedTools {
					assert.Contains(t, tools, expectedTool)
				}

				for _, notExpectedTool := range tt.notExpectedTools {
					assert.NotContains(t, tools, notExpectedTool)
				}
			}
		})
	}
}

//nolint:goconst
func TestRegisterToolsFromSpec(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                  string
		oasContent            string
		tagFilter             []string
		insecureSkipTLSVerify bool
		expectedTools         []string
		notExpectedTools      []string
	}{
		{
			name: "should register tools with no tag filter",
			oasContent: `{
				"openapi": "3.0.0", "info": {"title": "API", "version": "1.0"},
				"paths": {
					"/test1": {"get": {"operationId": "getTest1", "tags": ["A"], "responses": {"200": {"description": "OK"}}}},
					"/test2": {"get": {"operationId": "getTest2", "tags": ["B"], "responses": {"200": {"description": "OK"}}}}
				}
			}`,
			tagFilter:             []string{},
			insecureSkipTLSVerify: false,
			expectedTools:         []string{"getTest1", "getTest2", "info"},
		},
		{
			name: "should register only tools matching the tag filter",
			oasContent: `{
				"openapi": "3.0.0", "info": {"title": "API", "version": "1.0"},
				"paths": {
					"/test1": {"get": {"operationId": "getTest1", "tags": ["A"], "responses": {"200": {"description": "OK"}}}},
					"/test2": {"get": {"operationId": "getTest2", "tags": ["B"], "responses": {"200": {"description": "OK"}}}}
				}
			}`,
			tagFilter:             []string{"A"},
			insecureSkipTLSVerify: false,
			expectedTools:         []string{"getTest1", "info"},
			notExpectedTools:      []string{"getTest2"},
		},
		{
			name: "should register tools if any of their tags match the filter",
			oasContent: `{
				"openapi": "3.0.0", "info": {"title": "API", "version": "1.0"},
				"paths": {
					"/test1": {"get": {"operationId": "getTest1", "tags": ["A", "C"], "responses": {"200": {"description": "OK"}}}},
					"/test2": {"get": {"operationId": "getTest2", "tags": ["B"], "responses": {"200": {"description": "OK"}}}}
				}
			}`,
			tagFilter:             []string{"A", "B"},
			insecureSkipTLSVerify: false,
			expectedTools:         []string{"getTest1", "getTest2", "info"},
			notExpectedTools:      []string{},
		},
		{
			name: "should correctly format operation names",
			oasContent: `{
				"openapi": "3.0.0", "info": {"title": "API", "version": "1.0"},
				"paths": {
					"/test1": {"get": {"operationId": "TrentoWeb_V1_SomeController.action", "tags": ["A"], "responses": {"200": {"description": "OK"}}}},
					"/test2": {"get": {"operationId": "WandaWeb_V2_Another.action", "tags": ["A"], "responses": {"200": {"description": "OK"}}}},
					"/test3": {"get": {"operationId": "NoPrefixControllerAction", "tags": ["A"], "responses": {"200": {"description": "OK"}}}}
				}
			}`,
			tagFilter:             []string{"A"},
			insecureSkipTLSVerify: false,
			expectedTools:         []string{"Some_action", "Another_action", "NoPrefixAction", "info"},
		},
		{
			name: "should configure HTTP client with TLS ignore verification enabled",
			oasContent: `{
				"openapi": "3.0.0",
				"info": {"title": "Test API", "version": "1.0"},
				"servers": [{"url": "https://test.example.com"}],
				"paths": {
					"/test": {
						"get": {
							"operationId": "testOperation",
							"tags": ["Test"],
							"responses": {"200": {"description": "OK"}}
						}
					}
				}
			}`,
			tagFilter:             []string{},
			insecureSkipTLSVerify: true,
			expectedTools:         []string{"testOperation", "info"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			srv := server.CreateMCPServer(t.Context(), &server.ServeOptions{Name: "test", Version: "v1"})
			serveOpts := &server.ServeOptions{
				TagFilter:             tt.tagFilter,
				InsecureSkipTLSVerify: tt.insecureSkipTLSVerify,
			}

			tmpFile := createTempOASFile(t, tt.oasContent)

			oasDoc, err := openapi2mcp.LoadOpenAPISpec(tmpFile)
			require.NoError(t, err)

			tools := server.RegisterToolsFromSpec(srv, oasDoc, serveOpts)

			require.NotNil(t, tools)

			for _, expectedTool := range tt.expectedTools {
				assert.Contains(t, tools, expectedTool, "expected tool not found")
			}

			for _, notExpectedTool := range tt.notExpectedTools {
				assert.NotContains(t, tools, notExpectedTool, "unexpected tool found")
			}
		})
	}
}

//nolint:goconst
func TestHandleToolsRegistrationWithURL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		oasContent    string
		trentoURL     string
		tagFilter     []string
		expectErr     bool
		errContains   string
		expectedTools int
	}{
		{
			name:          "should register tools from URL with Trento URL override",
			oasContent:    createSimpleOASContent(),
			trentoURL:     "https://custom-trento.example.com",
			tagFilter:     []string{"MCP"},
			expectErr:     false,
			expectedTools: 2, // getTest + info
		},
		{
			name:        "invalid OAS from URL",
			oasContent:  `{ "invalid": "json"`,
			trentoURL:   "https://trento.test",
			tagFilter:   []string{"MCP"},
			expectErr:   true,
			errContains: "failed to parse OpenAPI spec",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(tt.oasContent))
			}))
			defer testServer.Close()

			serveOpts := &server.ServeOptions{
				Name:                  "mcp-server-trento",
				Version:               "1.0.0",
				OASPath:               []string{testServer.URL + "/openapi.json"},
				TrentoURL:             tt.trentoURL,
				TagFilter:             tt.tagFilter,
				InsecureSkipTLSVerify: false,
			}

			srv := server.CreateMCPServer(t.Context(), serveOpts)
			require.NotNil(t, srv)

			srv, tools, err := server.HandleToolsRegistration(t.Context(), srv, serveOpts)

			if tt.expectErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errContains)
			} else {
				require.NoError(t, err)
				require.NotNil(t, srv)
				assert.Len(t, tools, tt.expectedTools)
			}
		})
	}
}

//nolint:paralleltest,goconst
func TestHandleMCPServerRun(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		transport   utils.TransportType
		stateful    bool
		path        string
		expectErr   bool
		errContains string
	}{
		{
			name:      "should start and stop streamable transport",
			transport: utils.TransportStreamable,
			path:      "/mcp",
			expectErr: false,
		},
		{
			name:      "should start and stop stateful streamable transport",
			transport: utils.TransportStreamable,
			stateful:  true,
			path:      "/mcp",
			expectErr: false,
		},
		{
			name:      "should start and stop sse transport",
			transport: utils.TransportSSE,
			path:      "/sse",
			expectErr: false,
		},
		{
			name:        "should fail with invalid transport",
			transport:   "invalid-transport",
			expectErr:   true,
			errContains: "invalid transport type",
		},
		{
			name:        "should fail if port is in use for streamable",
			transport:   utils.TransportStreamable,
			expectErr:   true,
			errContains: "address",
		},
		{
			name:        "should fail if port is in use for sse",
			transport:   utils.TransportSSE,
			expectErr:   true,
			errContains: "address",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			srv := server.CreateMCPServer(ctx, &server.ServeOptions{Name: "test", Version: "v1"})
			port := getAvailablePort(t)

			// For the "port in use" test, occupy the port before starting the server
			if strings.Contains(tt.errContains, "address") {
				lc := net.ListenConfig{KeepAlive: time.Second}
				l, err := lc.Listen(ctx, "tcp", fmt.Sprintf(":%d", port))
				require.NoError(t, err)

				defer l.Close() //nolint:errcheck
				// Give the OS a moment to register the port as in use
				time.Sleep(200 * time.Millisecond)
			}

			serveOpts := &server.ServeOptions{
				Port:      port,
				Transport: tt.transport,
				Stateful:  tt.stateful,
			}

			if tt.expectErr {
				serverErrChan := make(chan error, 1)
				mcpServer, err := server.HandleMCPServerRun(ctx, srv, serveOpts, serverErrChan)

				if strings.Contains(tt.errContains, "address") {
					// For port conflict tests, the function returns successfully but error comes through channel
					require.NoError(t, err)
					require.NotNil(t, mcpServer)

					// Wait for the error from the channel
					select {
					case chanErr := <-serverErrChan:
						assert.Contains(t, chanErr.Error(), tt.errContains)
					case <-time.After(2 * time.Second):
						t.Fatal("expected error from server error channel but got none")
					}
				} else {
					// For other errors (like invalid transport), expect immediate error
					require.Error(t, err)
					assert.Contains(t, err.Error(), tt.errContains)
				}
			} else {
				checkURL := (&url.URL{Scheme: utils.HTTPScheme, Host: fmt.Sprintf("localhost:%d", port), Path: tt.path}).String()
				testServerShutdown(t, cancel, func() error {
					serverErrChan := make(chan error, 1)

					mcpServer, err := server.HandleMCPServerRun(ctx, srv, serveOpts, serverErrChan)
					if err != nil {
						return err
					}
					// Use waitForShutdownSingle helper for testing
					return waitForShutdownSingle(ctx, t, mcpServer, serverErrChan)
				}, checkURL, "TestHandleServerRun timed out waiting for shutdown")
			}
		})
	}
}

func TestLoadOpenAPISpec_MultipleFiles(t *testing.T) {
	t.Parallel()

	oasContent1 := createSimpleOASContent()
	oasContent2 := strings.Replace(oasContent1, "getTest", "getTest2", 1)

	tmpFile1 := createTempOASFile(t, oasContent1)
	tmpFile2 := createTempOASFile(t, oasContent2)

	srv := server.CreateMCPServer(t.Context(), &server.ServeOptions{Name: "test", Version: "v1"})
	serveOpts := &server.ServeOptions{OASPath: []string{tmpFile1, tmpFile2}}
	_, tools, err := server.HandleToolsRegistration(t.Context(), srv, serveOpts)
	require.NoError(t, err)
	assert.Contains(t, tools, "getTest")
	assert.Contains(t, tools, "getTest2")
}

func waitForServerReady(t *testing.T, urlStr string, timeout time.Duration) {
	t.Helper()

	client := http.Client{}

	deadline := time.Now().Add(timeout)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, urlStr, nil)
	require.NoError(t, err)

	for time.Now().Before(deadline) {
		// Use client.Do to ensure the context is passed for cancellation
		// and to avoid issues with client.Get's default redirect behavior
		resp, err := client.Do(req) // nolint:gosec // This is just a test, no SSRF risk
		if err == nil {
			_ = resp.Body.Close()
			// Consider the server ready if it returns any non-5xx response.
			// Streamable/SSE handlers may return 200, 405, or 404 on GET depending on implementation.
			if resp.StatusCode < 500 {
				return
			}
		}

		time.Sleep(200 * time.Millisecond)
	}

	t.Fatalf("server at %s not ready after %v", urlStr, timeout)
}

// Helper functions for test setup and cleanup

// mockStoppableServer is a mock implementation of the StoppableServer interface for testing.
type mockStoppableServer struct {
	startErr    error
	shutdownErr error
}

func (m *mockStoppableServer) Start(_ string) error {
	return m.startErr
}
func (m *mockStoppableServer) Shutdown(_ context.Context) error { return m.shutdownErr }

// createSimpleOASContent returns a simple and valid OAS content with a single operation.
func createSimpleOASContent() string {
	oasContent := `
{
	"openapi": "3.0.0",
	"info": {
		"title": "Simple API",
		"version": "1.0.0"
	},
	"paths": {
		"/test": {
			"get": {
				"operationId": "getTest",
				"summary": "A test endpoint",
				"tags": [
					"MCP"
				],
				"responses": {
					"200": {
						"description": "OK"
					}
				}
			}
		}
	}
}`

	return oasContent
}

// createTempOASFile creates a temporary OpenAPI specification file for testing.
func createTempOASFile(t *testing.T, oasContent string) string {
	t.Helper()

	tmpFile, err := os.CreateTemp(t.TempDir(), "openapi-*.json")
	require.NoError(t, err)
	t.Cleanup(func() { err = os.Remove(tmpFile.Name()); require.NoError(t, err) }) // nolint:gosec // This is just a test, no SSRF risk

	_, err = tmpFile.WriteString(oasContent)
	require.NoError(t, err)
	err = tmpFile.Close()
	require.NoError(t, err)

	return tmpFile.Name()
}

// getAvailablePort finds an available port for testing.
func getAvailablePort(t *testing.T) int {
	t.Helper()

	lc := net.ListenConfig{KeepAlive: time.Second}
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	port := l.Addr().(*net.TCPAddr).Port //nolint:forcetypeassert
	err = l.Close()
	require.NoError(t, err)

	return port
}

// setupServerTest is a helper that creates a test MCP server and gets an available port
//
//nolint:revive
func setupServerTest(ctx context.Context, t *testing.T) (*mcp.Server, int, string) {
	t.Helper()

	mcpSrv := server.CreateMCPServer(ctx, &server.ServeOptions{Name: "test", Version: "v1"})

	lc := net.ListenConfig{KeepAlive: time.Second}
	l, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	addr := l.Addr().String()
	port := l.Addr().(*net.TCPAddr).Port //nolint:forcetypeassert
	err = l.Close()
	require.NoError(t, err)

	return mcpSrv, port, addr
}

// testServerShutdown is a helper that starts a server function in a goroutine,
// waits for it to be ready, triggers shutdown via context cancellation,
// and verifies graceful shutdown.
func testServerShutdown(
	t *testing.T,
	cancel context.CancelFunc,
	serverFn func() error,
	checkURL string,
	timeoutMsg string,
) {
	t.Helper()

	errChan := make(chan error, 1)

	go func() {
		errChan <- serverFn()
	}()

	// Wait for the server to be ready
	waitForServerReady(t, checkURL, 5*time.Second)

	// Cancel the context to trigger shutdown
	cancel()

	// Give the server a moment to clean up goroutines (especially for SSE)
	time.Sleep(200 * time.Millisecond)

	// Wait for server to return
	select {
	case err := <-errChan:
		require.NoError(t, err, "server should exit gracefully")
	case <-time.After(10 * time.Second):
		t.Fatal(timeoutMsg)
	}
}

func TestSetAPIKeyInContext(t *testing.T) {
	t.Parallel()

	const testHeaderName = "X-Test-Api-Key"

	tests := []struct {
		name            string
		headerName      string
		headerValue     string
		headerPresent   bool
		stateless       bool
		expectInContext bool
		expectedAPIKey  string
	}{
		{
			name:            "should store API key in context when header is present",
			headerName:      testHeaderName,
			headerValue:     "my-secret-key",
			headerPresent:   true,
			expectInContext: true,
			expectedAPIKey:  "my-secret-key",
		},
		{
			name:            "should not store API key when header is absent",
			headerName:      testHeaderName,
			headerValue:     "",
			headerPresent:   false,
			expectInContext: false,
			expectedAPIKey:  "",
		},
		{
			name:            "should not store API key when header value is empty",
			headerName:      testHeaderName,
			headerValue:     "",
			headerPresent:   true,
			expectInContext: false,
			expectedAPIKey:  "",
		},
		{
			name:            "should handle different header names",
			headerName:      "X-Custom-Auth",
			headerValue:     "custom-key-123",
			headerPresent:   true,
			expectInContext: true,
			expectedAPIKey:  "custom-key-123",
		},
		{
			name:            "should still store API key in context when stateless",
			headerName:      testHeaderName,
			headerValue:     "stateless-key",
			headerPresent:   true,
			stateless:       true,
			expectInContext: true,
			expectedAPIKey:  "stateless-key",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Create request with the chosen header
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "/mcp", nil)
			require.NoError(t, err)

			if tt.headerPresent {
				req.Header.Set(tt.headerName, tt.headerValue)
			}

			server.SetAPIKeyInContext(req, tt.headerName, tt.stateless)

			// Get the value of the context key
			ctxValue := req.Context().Value(server.SessionBearerTokenKey)

			if tt.expectInContext {
				require.NotNil(t, ctxValue)
				apiKey, ok := ctxValue.(string)
				require.True(t, ok)
				assert.Equal(t, tt.expectedAPIKey, apiKey)
			} else {
				assert.Nil(t, ctxValue)
			}
		})
	}
}

//nolint:paralleltest
func TestSetAPIKeyInContextStatelessSuppressesLogging(t *testing.T) {
	originalLogger := slog.Default()
	defer slog.SetDefault(originalLogger)

	runWithCapturedLogs := func(stateless bool, headerPresent bool) string {
		var buf bytes.Buffer

		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))

		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "/mcp", nil)
		require.NoError(t, err)

		if headerPresent {
			req.Header.Set("Authorization", "some-token")
		}

		server.SetAPIKeyInContext(req, "Authorization", stateless)

		return buf.String()
	}

	assert.Empty(t, runWithCapturedLogs(true, true), "stateless mode must not log when the header is present")
	assert.Empty(t, runWithCapturedLogs(true, false), "stateless mode must not log when the header is absent")
	assert.NotEmpty(t, runWithCapturedLogs(false, true), "non-stateless mode should still log when the header is present")
	assert.NotEmpty(t, runWithCapturedLogs(false, false), "non-stateless mode should still log when the header is absent")
}

//nolint:goconst
func TestLoadOpenAPISpec(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		oasPath       string
		isHTTPLoad    bool
		oasContent    string
		expectErr     bool
		errContains   string
		expectedTitle string
	}{
		{
			name:          "should load from HTTP URL",
			oasPath:       "",
			isHTTPLoad:    true,
			oasContent:    createSimpleOASContent(),
			expectErr:     false,
			expectedTitle: "Simple API",
		},
		{
			name:          "should load from file path",
			oasPath:       "",
			isHTTPLoad:    false,
			oasContent:    createSimpleOASContent(),
			expectErr:     false,
			expectedTitle: "Simple API",
		},
		{
			name:        "invalid file",
			oasPath:     "/non/existent/file.json",
			isHTTPLoad:  false,
			oasContent:  "",
			expectErr:   true,
			errContains: "failed to read the API spec",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			serveOpts := &server.ServeOptions{
				Name:                  "mcp-server-trento",
				Version:               "1.0.0",
				OASPath:               []string{tt.oasPath},
				InsecureSkipTLSVerify: false,
			}

			var (
				cleanup func()
				path    string
			)

			if tt.isHTTPLoad {
				testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(tt.oasContent))
				}))
				path = testServer.URL + "/openapi.json"
				cleanup = testServer.Close
			} else {
				tmpFile := createTempOASFile(t, tt.oasContent)
				path = tmpFile
				cleanup = func() {}
			}

			defer cleanup()

			oasDoc, err := server.LoadOpenAPISpec(t.Context(), path, serveOpts)

			if tt.expectErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errContains)
				assert.Nil(t, oasDoc)
			} else {
				require.NoError(t, err)
				require.NotNil(t, oasDoc)
				assert.Equal(t, tt.expectedTitle, oasDoc.Info.Title)
			}
		})
	}
}

//nolint:goconst
func TestLoadOpenAPISpecFromURL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                  string
		oasContent            string
		statusCode            int
		InsecureSkipTLSVerify bool
		expectErr             bool
		oasPath               string
		errContains           string
		expectedTitle         string
	}{
		{
			name:                  "valid OAS from HTTP URL",
			oasContent:            createSimpleOASContent(),
			statusCode:            http.StatusOK,
			InsecureSkipTLSVerify: false,
			expectErr:             false,
			oasPath:               "",
			expectedTitle:         "Simple API",
		},
		{
			name:                  "valid OAS from HTTPS URL with insecure TLS",
			oasContent:            createSimpleOASContent(),
			statusCode:            http.StatusOK,
			InsecureSkipTLSVerify: true,
			expectErr:             false,
			oasPath:               "",
			expectedTitle:         "Simple API",
		},
		{
			name:                  "404 status code",
			oasContent:            createSimpleOASContent(),
			statusCode:            http.StatusNotFound,
			InsecureSkipTLSVerify: false,
			expectErr:             true,
			oasPath:               "",
			errContains:           "status code: 404",
		},
		{
			name:                  "invalid JSON",
			oasContent:            `{ "invalid": "json"`,
			statusCode:            http.StatusOK,
			InsecureSkipTLSVerify: false,
			expectErr:             true,
			oasPath:               "",
			errContains:           "failed to parse OpenAPI spec",
		},
		{
			name:                  "network error",
			oasContent:            createSimpleOASContent(),
			statusCode:            http.StatusOK,
			InsecureSkipTLSVerify: false,
			expectErr:             true,
			oasPath:               "http://non-existent-server.com/openapi.json",
			errContains:           "failed to fetch OpenAPI spec",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Verify User-Agent header is set
				userAgent := r.Header.Get("User-Agent")
				assert.Contains(t, userAgent, "mcp-server-trento")

				w.WriteHeader(tt.statusCode)
				_, _ = w.Write([]byte(tt.oasContent))
			}))
			defer testServer.Close()

			serveOpts := &server.ServeOptions{
				Name:                  "mcp-server-trento",
				Version:               "1.0.0",
				OASPath:               []string{""},
				InsecureSkipTLSVerify: tt.InsecureSkipTLSVerify,
			}

			// If oasPath is unset, use the test server url.
			if tt.oasPath == "" {
				serveOpts.OASPath[0] = testServer.URL + "/openapi.json"
			} else {
				serveOpts.OASPath[0] = tt.oasPath
			}

			oasDoc, err := server.LoadOpenAPISpecFromURL(t.Context(), serveOpts.OASPath[0], serveOpts)

			if tt.expectErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errContains)
				assert.Nil(t, oasDoc)
			} else {
				require.NoError(t, err)
				require.NotNil(t, oasDoc)
				assert.Equal(t, tt.expectedTitle, oasDoc.Info.Title)
			}
		})
	}
}

//nolint:goconst
func TestHandleToolsRegistrationAutodiscovery(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name               string
		trentoURL          string
		autodiscoveryPaths []string
		apiEndpointResp    map[string]apiResponse
		expectErr          bool
		errContains        string
		expectedTools      []string
		notExpectedTools   []string
		minToolsCount      int
	}{
		{
			name:               "invalid TrentoURL - parse error",
			trentoURL:          "http://exa mple.com", // space in host triggers parse error
			autodiscoveryPaths: []string{"/api/all/openapi"},
			expectErr:          true,
			errContains:        "parse error",
		},
		{
			name:               "invalid TrentoURL - missing scheme",
			trentoURL:          "trento.example.com", // no scheme
			autodiscoveryPaths: []string{"/api/all/openapi"},
			expectErr:          true,
			errContains:        "missing scheme",
		},
		{
			name:               "invalid TrentoURL - missing host",
			trentoURL:          "http:///api", // scheme present, host missing
			autodiscoveryPaths: []string{"/api/all/openapi"},
			expectErr:          true,
			errContains:        "missing host",
		},
		{
			name:               "successful autodiscovery with both endpoints working",
			trentoURL:          "https://trento.example.com",
			autodiscoveryPaths: []string{"/api/all/openapi", "/wanda/api/all/openapi"},
			apiEndpointResp: map[string]apiResponse{
				"/api/all/openapi": {
					statusCode: http.StatusOK,
					content:    createOASContentWithOperation(t, "getTrentoAPI", "TrentoAPI"),
				},
				"/wanda/api/all/openapi": {
					statusCode: http.StatusOK,
					content:    createOASContentWithOperation(t, "getWandaAPI", "WandaAPI"),
				},
			},
			expectErr:     false,
			expectedTools: []string{"getTrentoAPI", "getWandaAPI", "info"},
			minToolsCount: 3, // 2 operations + info from each spec
		},
		{
			name:      "autodiscovery fails if any endpoint fails (Trento API works, Wanda API fails)",
			trentoURL: "https://trento.example.com/",
			apiEndpointResp: map[string]apiResponse{
				"/api/all/openapi": {
					statusCode: http.StatusOK,
					content:    createOASContentWithOperation(t, "getTrentoAPI", "TrentoAPI"),
				},
				"/wanda/api/all/openapi": {
					statusCode: http.StatusNotFound,
					content:    "Not Found",
				},
			},
			expectErr:   true,
			errContains: "failed to read API spec from",
		},
		{
			name:      "autodiscovery fails if any endpoint fails (Wanda API works, Trento API fails)",
			trentoURL: "https://trento.example.com",
			apiEndpointResp: map[string]apiResponse{
				"/api/all/openapi": {
					statusCode: http.StatusInternalServerError,
					content:    "Server Error",
				},
				"/wanda/api/all/openapi": {
					statusCode: http.StatusOK,
					content:    createOASContentWithOperation(t, "getWandaAPI", "WandaAPI"),
				},
			},
			expectErr:   true,
			errContains: "failed to read API spec from",
		},
		{
			name:      "autodiscovery fails when both endpoints fail",
			trentoURL: "https://trento.example.com",
			apiEndpointResp: map[string]apiResponse{
				"/api/all/openapi": {
					statusCode: http.StatusNotFound,
					content:    "Not Found",
				},
				"/wanda/api/all/openapi": {
					statusCode: http.StatusInternalServerError,
					content:    "Server Error",
				},
			},
			expectErr:   true,
			errContains: "failed to read API spec from",
		},
		{
			name:      "autodiscovery fails with invalid JSON from endpoint",
			trentoURL: "https://trento.example.com",
			apiEndpointResp: map[string]apiResponse{
				"/api/all/openapi": {
					statusCode: http.StatusOK,
					content:    `{ "invalid": "json"`,
				},
				"/wanda/api/all/openapi": {
					statusCode: http.StatusOK,
					content:    `{ "another": "invalid json"`,
				},
			},
			expectErr:   true,
			errContains: "failed to parse OpenAPI spec",
		},
		{
			name:        "fails when no Trento URL provided for autodiscovery",
			trentoURL:   "",
			expectErr:   true,
			errContains: "no OAS paths provided and no Trento URL configured for autodiscovery",
		},
		{
			name:               "fails when no autodiscovery paths configured",
			trentoURL:          "https://trento.example.com",
			autodiscoveryPaths: []string{},
			expectErr:          true,
			errContains:        "no OAS paths provided and no autodiscovery paths configured",
		},
		{
			name:               "handles trailing slash in Trento URL correctly",
			trentoURL:          "https://trento.example.com/////",
			autodiscoveryPaths: []string{"/api/all/openapi"},
			apiEndpointResp: map[string]apiResponse{
				"/api/all/openapi": {
					statusCode: http.StatusOK,
					content:    createOASContentWithOperation(t, "getTrentoAPI", "TrentoAPI"),
				},
			},
			expectErr:     false,
			expectedTools: []string{"getTrentoAPI", "info"},
			minToolsCount: 2,
		},
		{
			name:               "successful autodiscovery with custom paths",
			trentoURL:          "https://trento.example.com",
			autodiscoveryPaths: []string{"/api/v1/openapi", "/custom/api/openapi"},
			apiEndpointResp: map[string]apiResponse{
				"/api/v1/openapi": {
					statusCode: http.StatusOK,
					content:    createOASContentWithOperation(t, "getCustomAPI", "CustomAPI"),
				},
				"/custom/api/openapi": {
					statusCode: http.StatusOK,
					content:    createOASContentWithOperation(t, "getSpecialAPI", "SpecialAPI"),
				},
			},
			expectErr:     false,
			expectedTools: []string{"getCustomAPI", "getSpecialAPI", "info"},
			minToolsCount: 3,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			srv := server.CreateMCPServer(t.Context(), &server.ServeOptions{Name: "test", Version: "v1"})

			// Create a test server that handles multiple endpoints
			testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if resp, exists := tt.apiEndpointResp[r.URL.Path]; exists {
					w.WriteHeader(resp.statusCode)
					_, _ = w.Write([]byte(resp.content))

					return
				}
				// Default to 404 for unknown paths
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte("Not Found"))
			}))
			defer testServer.Close()

			// Replace the trentoURL with our test server URL for the test
			testTrentoURL := tt.trentoURL
			if tt.trentoURL != "" && len(tt.apiEndpointResp) > 0 {
				testTrentoURL = testServer.URL
			}

			// Set default autodiscovery paths if not specified in test
			autodiscoveryPaths := tt.autodiscoveryPaths
			if len(autodiscoveryPaths) == 0 && tt.trentoURL != "" && !strings.Contains(tt.errContains, "no autodiscovery paths") {
				autodiscoveryPaths = []string{"/api/all/openapi", "/wanda/api/all/openapi"}
			}

			serveOpts := &server.ServeOptions{
				Name:               "mcp-server-trento",
				Version:            "1.0.0",
				OASPath:            []string{}, // Empty to trigger autodiscovery
				TrentoURL:          testTrentoURL,
				TagFilter:          []string{}, // No filtering for these tests
				AutodiscoveryPaths: autodiscoveryPaths,
			}

			// Execute the function under test
			_, tools, err := server.HandleToolsRegistration(t.Context(), srv, serveOpts)

			// Assertions
			if tt.expectErr {
				require.Error(t, err)

				if tt.errContains != "" {
					assert.Contains(t, err.Error(), tt.errContains)
				}
			} else {
				require.NoError(t, err)
				require.NotNil(t, tools)

				if tt.minToolsCount > 0 {
					assert.GreaterOrEqual(t, len(tools), tt.minToolsCount,
						"Expected at least %d tools, got %d: %v", tt.minToolsCount, len(tools), tools)
				}

				for _, expectedTool := range tt.expectedTools {
					assert.Contains(t, tools, expectedTool,
						"Expected tool '%s' not found in tools: %v", expectedTool, tools)
				}

				for _, notExpectedTool := range tt.notExpectedTools {
					assert.NotContains(t, tools, notExpectedTool,
						"Unexpected tool '%s' found in tools: %v", notExpectedTool, tools)
				}
			}
		})
	}
}

//nolint:goconst
func TestHandleToolsRegistrationMixedScenarios(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		oasPath       []string
		trentoURL     string
		expectErr     bool
		errContains   string
		expectedTools []string
		description   string
	}{
		{
			name:          "explicit paths provided should not trigger autodiscovery",
			oasPath:       []string{},                   // Will be set to temp file path
			trentoURL:     "https://trento.example.com", // Should be ignored
			expectErr:     false,
			expectedTools: []string{"getExplicitTest", "info"},
			description:   "When explicit OAS paths are provided, autodiscovery should not be attempted",
		},
		{
			name:        "explicit path failure should fail immediately (not try autodiscovery)",
			oasPath:     []string{"/nonexistent/file.json"},
			trentoURL:   "https://trento.example.com",
			expectErr:   true,
			errContains: "failed to read API spec from /nonexistent/file.json",
			description: "Explicit path failures should not fall back to autodiscovery",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			srv := server.CreateMCPServer(t.Context(), &server.ServeOptions{Name: "test", Version: "v1"})

			// For the first test, create a temp file
			var actualOASPath []string

			if len(tt.oasPath) == 0 {
				tmpFile := createTempOASFile(t, createOASContentWithOperation(t, "getExplicitTest", "ExplicitAPI"))
				actualOASPath = []string{tmpFile}
			} else {
				actualOASPath = tt.oasPath
			}

			serveOpts := &server.ServeOptions{
				Name:      "mcp-server-trento",
				Version:   "1.0.0",
				OASPath:   actualOASPath,
				TrentoURL: tt.trentoURL,
				TagFilter: []string{},
			}

			// Execute the function under test
			_, tools, err := server.HandleToolsRegistration(t.Context(), srv, serveOpts)

			// Assertions
			if tt.expectErr {
				require.Error(t, err, tt.description)

				if tt.errContains != "" {
					assert.Contains(t, err.Error(), tt.errContains)
				}
			} else {
				require.NoError(t, err, tt.description)
				require.NotNil(t, tools)

				for _, expectedTool := range tt.expectedTools {
					assert.Contains(t, tools, expectedTool)
				}
			}
		})
	}
}

//nolint:goconst
func TestServerURLBehavior(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name              string
		isRemote          bool
		trentoURL         string
		originalServerURL string
	}{
		{
			name:              "remote URL with TrentoURL should leave server untouched",
			isRemote:          true,
			trentoURL:         "https://trento.example.com",
			originalServerURL: "https://trento.example.com/api/v1",
		},
		{
			name:              "local file with no TrentoURL should leave server untouched",
			isRemote:          false,
			trentoURL:         "",
			originalServerURL: "https://trento.example.com/wanda/api/v1",
		},
		{
			name:              "local file with TrentoURL should leave server untouched",
			isRemote:          false,
			trentoURL:         "https://trento.example.com",
			originalServerURL: "https://trento.example.com/wanda/api/v1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var oasPath string

			srv := server.CreateMCPServer(t.Context(), &server.ServeOptions{Name: "test", Version: "v1"})

			oasContent := createOASContentWithServer(t, "testOp", "TestAPI", tt.originalServerURL)

			if tt.isRemote {
				// Create a test HTTP server
				testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(oasContent))
				}))
				defer testServer.Close()

				oasPath = testServer.URL + "/openapi.json"
			} else {
				// Create a local file
				oasPath = createTempOASFile(t, oasContent)
			}

			serveOpts := &server.ServeOptions{
				Name:      "mcp-server-trento",
				Version:   "1.0.0",
				OASPath:   []string{oasPath},
				TrentoURL: tt.trentoURL,
				TagFilter: []string{},
			}

			oasDoc, err := server.LoadOpenAPISpec(t.Context(), oasPath, serveOpts)
			require.NoError(t, err)

			_, _, err = server.HandleToolsRegistration(t.Context(), srv, serveOpts)
			require.NoError(t, err)

			// Server URL should remain untouched
			assert.NotNil(t, oasDoc.Servers)

			if len(oasDoc.Servers) > 0 {
				assert.Equal(t, tt.originalServerURL, oasDoc.Servers[0].URL)
			}
		})
	}
}

// Helper types and functions for autodiscovery tests

type apiResponse struct {
	statusCode int
	content    string
}

// createOASContentWithOperation creates OAS content with a specific operation for testing.
func createOASContentWithOperation(t *testing.T, operationID, tag string) string {
	t.Helper()

	return fmt.Sprintf(`{
	"openapi": "3.0.0",
	"info": {
		"title": "%s API",
		"version": "1.0.0"
	},
	"paths": {
		"/test": {
			"get": {
				"operationId": "%s",
				"summary": "A test endpoint for %s",
				"tags": ["%s"],
				"responses": {
					"200": {
						"description": "OK"
					}
				}
			}
		}
	}
}`, tag, operationID, tag, tag)
}

// createOASContentWithServer creates OAS content with a specific server URL.
func createOASContentWithServer(t *testing.T, operationID, tag, serverURL string) string {
	t.Helper()

	return fmt.Sprintf(`{
	"openapi": "3.0.0",
	"info": {
		"title": "%s API",
		"version": "1.0.0"
	},
	"servers": [
		{
			"url": "%s"
		}
	],
	"paths": {
		"/test": {
			"get": {
				"operationId": "%s",
				"summary": "A test endpoint for %s",
				"tags": ["%s"],
				"responses": {
					"200": {
						"description": "OK"
					}
				}
			}
		}
	}
}`, tag, serverURL, operationID, tag, tag)
}

// TestComplexQueryParameters ensures the serialization for query parameters is the proper one.
// See https://spec.openapis.org/oas/latest#style-examples
// TODO(TRNT-4420): the openapi-mcp library should support all styles/explode combinations,
// but currently we added FixArrayQueryParameters to convert to exploded format before reaching the upstream API.
//
//nolint:goconst
func TestComplexQueryParameters(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		arrayParamValues []string
		style            string // empty = default (form), "spaceDelimited", "pipeDelimited", "deepObject"
		explode          *bool  // nil = default (true)
		expectedRawQuery string
	}{
		// Array serialization - default style/explode cases (form + explode=true)
		{
			name:             "array form explode=true - multiple values",
			arrayParamValues: []string{"debug", "info", "warning", "critical"},
			expectedRawQuery: "severity=debug&severity=info&severity=warning&severity=critical",
		},
		{
			name:             "array form explode=true - single value",
			arrayParamValues: []string{"error"},
			expectedRawQuery: "level=error",
		},
		// Array serialization - other styles (regression tests: openapi-mcp currently encodes all as form+explode=true)
		{
			name:             "array form explode=false (currently: form explode=true, future: comma-separated)",
			arrayParamValues: []string{"blue", "black", "brown"},
			style:            "form",
			explode:          ptr(false),
			expectedRawQuery: "color=blue&color=black&color=brown", // TODO: change to "color=blue,black,brown" when supported
		},
		{
			name:             "array spaceDelimited (currently: form explode=true, future: space-separated)",
			arrayParamValues: []string{"blue", "black", "brown"},
			style:            "spaceDelimited",
			expectedRawQuery: "color=blue&color=black&color=brown", // TODO: change to "color=blue%20black%20brown" when supported
		},
		{
			name:             "array pipeDelimited (currently: form explode=true, future: pipe-separated)",
			arrayParamValues: []string{"blue", "black", "brown"},
			style:            "pipeDelimited",
			expectedRawQuery: "color=blue&color=black&color=brown", // TODO: change to "color=blue%7Cblack%7Cbrown" when supported
		},
		{
			name:             "array spaceDelimited explode=true (spec: n/a, currently: form explode=true)",
			arrayParamValues: []string{"blue", "black", "brown"},
			style:            "spaceDelimited",
			explode:          ptr(true),
			expectedRawQuery: "color=blue&color=black&color=brown", // Undefined by spec, handled as form explode=true
		},
		{
			name:             "array pipeDelimited explode=true (spec: n/a, currently: form explode=true)",
			arrayParamValues: []string{"blue", "black", "brown"},
			style:            "pipeDelimited",
			explode:          ptr(true),
			expectedRawQuery: "color=blue&color=black&color=brown", // Undefined by spec, handled as form explode=true
		},
		// Object serialization (passed as arrays, openapi-mcp encodes as form+explode=true)
		{
			name:             "object form explode=true - key-value pairs",
			arrayParamValues: []string{"R", "100", "G", "200", "B", "150"},
			style:            "form",
			explode:          ptr(true),
			expectedRawQuery: "color=R&color=100&color=G&color=200&color=B&color=150",
		},
		{
			name:             "object form explode=false (currently: form explode=true, future: comma-separated)",
			arrayParamValues: []string{"R", "100", "G", "200", "B", "150"},
			style:            "form",
			explode:          ptr(false),
			expectedRawQuery: "color=R&color=100&color=G&color=200&color=B&color=150", // TODO: change to "color=R,100,G,200,B,150" when supported
		},
		{
			name:             "object spaceDelimited (currently: form explode=true, future: space-separated)",
			arrayParamValues: []string{"R", "100", "G", "200"},
			style:            "spaceDelimited",
			expectedRawQuery: "color=R&color=100&color=G&color=200", // TODO: change to "color=R%20100%20G%20200" when supported
		},
		{
			name:             "object pipeDelimited (currently: form explode=true, future: pipe-separated)",
			arrayParamValues: []string{"R", "100", "G", "200"},
			style:            "pipeDelimited",
			expectedRawQuery: "color=R&color=100&color=G&color=200", // TODO: change to "color=R%7C100%7CG%7C200" when supported
		},
		{
			name:             "object spaceDelimited explode=true (spec: n/a, currently: form explode=true)",
			arrayParamValues: []string{"R", "100", "G", "200"},
			style:            "spaceDelimited",
			explode:          ptr(true),
			expectedRawQuery: "color=R&color=100&color=G&color=200", // Undefined by spec, handled as form explode=true
		},
		{
			name:             "object pipeDelimited explode=true (spec: n/a, currently: form explode=true)",
			arrayParamValues: []string{"R", "100", "G", "200"},
			style:            "pipeDelimited",
			explode:          ptr(true),
			expectedRawQuery: "color=R&color=100&color=G&color=200", // Undefined by spec, handled as form explode=true
		},
		{
			name:             "object deepObject (currently: form explode=true, future: bracket notation)",
			arrayParamValues: []string{"R", "100", "G", "200"},
			style:            "deepObject",
			expectedRawQuery: "color=R&color=100&color=G&color=200", // TODO: change to "color%5BR%5D=100&color%5BG%5D=200" when supported
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			toolName := strings.ReplaceAll(tt.name, " ", "_")

			// Extract parameter name from expectedRawQuery (the part before the first '=')
			paramName, _, _ := strings.Cut(tt.expectedRawQuery, "=")

			var capturedRequest *http.Request
			mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				capturedRequest = r.Clone(r.Context())
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"data": []}`))
			}))
			defer mockServer.Close()

			// Build OAS content as a complete JSON object (no tabs)
			paramDef := fmt.Sprintf(`{"name":"%s","in":"query"`, paramName)
			if tt.style != "" {
				paramDef += fmt.Sprintf(`,"style":"%s"`, tt.style)
			}
			if tt.explode != nil {
				paramDef += fmt.Sprintf(`,"explode":%v`, *tt.explode)
			}
			paramDef += `,"schema":{"type":"array","items":{"type":"string"}}}`

			oasContent := fmt.Sprintf(`
{
  "openapi": "3.0.0",
  "info": { "title": "Test API", "version": "1.0.0"},
  "servers": [{ "url": "%s" }],
  "paths": {
    "/test": {
      "get": {
        "operationId": "%s",
        "tags": ["Test"],
        "parameters": [%s],
        "responses": {
          "200": {
            "description": "Success",
            "content": { "application/json": { "schema": { "type": "object" } } }
          }
        }
      }
    }
  }
}
`, mockServer.URL, toolName, paramDef)

			tmpFile := createTempOASFile(t, oasContent)
			srv := server.CreateMCPServer(t.Context(), &server.ServeOptions{Name: "test", Version: "v1"})
			serveOpts := &server.ServeOptions{
				Name:      "test-server",
				Version:   "1.0.0",
				OASPath:   []string{tmpFile},
				TrentoURL: mockServer.URL,
			}

			srv, tools, err := server.HandleToolsRegistration(t.Context(), srv, serveOpts)
			require.NoError(t, err)
			require.Contains(t, tools, toolName, "Tool should be registered")

			clientTransport, serverTransport := mcp.NewInMemoryTransports()
			_, err = srv.Connect(t.Context(), serverTransport, nil)
			require.NoError(t, err)

			clientImpl := &mcp.Implementation{Name: "test-client", Version: "0.1.0"}
			client := mcp.NewClient(clientImpl, nil)
			cs, err := client.Connect(t.Context(), clientTransport, nil)
			require.NoError(t, err)
			defer func() { _ = cs.Close() }()

			ctxWithTimeout, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			// Call tool with array parameter
			result, err := cs.CallTool(ctxWithTimeout, &mcp.CallToolParams{
				Name: toolName,
				Arguments: map[string]any{
					paramName: tt.arrayParamValues,
				},
			})
			require.NoError(t, err)
			require.NotNil(t, result)
			assert.False(t, result.IsError)

			require.NotNil(t, capturedRequest, tt.name)

			// Validate query string doesn't contain stringified array format
			rawQuery := capturedRequest.URL.RawQuery
			require.NotContains(t, rawQuery, "%5B", "Should not contain encoded [")
			require.NotContains(t, rawQuery, "%5D", "Should not contain encoded ]")
			require.NotContains(t, rawQuery, "[", "Should not contain [")
			require.NotContains(t, rawQuery, "]", "Should not contain ]")
			require.Contains(t, rawQuery, tt.expectedRawQuery, "Query should match expected format")

			// Validate array values are present in query
			queryValues := capturedRequest.URL.Query()
			actualArrayValues := queryValues[paramName]
			require.Equal(t, tt.arrayParamValues, actualArrayValues, "Array parameter values should match")
		})
	}
}

func ptr[T any](v T) *T {
	return &v
}

func TestServeOptionsIsStateful(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		opts     server.ServeOptions
		expected bool
	}{
		{name: "streamable is stateless by default", opts: server.ServeOptions{Transport: utils.TransportStreamable}, expected: false},
		{name: "streamable with the stateful flag", opts: server.ServeOptions{Transport: utils.TransportStreamable, Stateful: true}, expected: true},
		{name: "sse is always stateful", opts: server.ServeOptions{Transport: utils.TransportSSE}, expected: true},
		{name: "sse with the stateful flag", opts: server.ServeOptions{Transport: utils.TransportSSE, Stateful: true}, expected: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tt.expected, server.IsStateful(&tt.opts))
		})
	}
}
