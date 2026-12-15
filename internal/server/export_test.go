// SPDX-FileCopyrightText: SUSE LLC
// SPDX-License-Identifier: GPL-3.0-or-later

//nolint:gochecknoglobals
package server

var (
	BearerTokenEnv              = bearerTokenEnv
	CheckAPIServiceHealth       = checkAPIServiceHealth
	CheckMCPServer              = checkMCPServer
	CreateLivenessChecker       = createLivenessChecker
	CreateMCPServer             = createMCPServer
	CreateOASPathHealthChecks   = createOASPathHealthChecks
	CreateReadinessChecker      = createReadinessChecker
	CreateSingleOASHealthCheck  = createSingleOASHealthCheck
	HandleMCPServerRun          = handleMCPServerRun
	IsStateful                  = (*ServeOptions).isStateful
	HandleToolsRegistration     = handleToolsRegistration
	LoadOpenAPISpec             = loadOpenAPISpec
	LoadOpenAPISpecFromURL      = loadOpenAPISpecFromURL
	MethodCallTool              = methodCallTool
	MethodInitialize            = methodInitialize
	RegisterToolsFromSpec       = registerToolsFromSpec
	SessionBearerTokenKey       = sessionBearerTokenKey
	SessionTokens               = &sessionTokens
	SetAPIKeyInContext          = setAPIKeyInContext
	StartHealthServer           = startHealthServer
	StartSSEServer              = startSSEServer
	StartServer                 = startServer
	StartStreamableHTTPServer   = startStreamableHTTPServer
	WaitForShutdown             = waitForShutdown
	WithAuthMiddleware          = withAuthMiddleware
	WithLogger                  = withLogger
	WithStatelessAuthMiddleware = withStatelessAuthMiddleware
)
