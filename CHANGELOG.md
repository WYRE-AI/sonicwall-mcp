# Changelog

## [Unreleased]

### Added

- Read-only SonicWall NSM MCP server with 37 tools (20 `read`, 17 `admin`), including tool tier selection.
- HTTP transport with S2S gateway authentication, a `/health` endpoint, and a stdio entry point.
- Configuration and deployment surface: `.env.example` variables, `server.json` settings, the Dockerfile image, and the `docker-compose.yml` service.

### Security

- NSM host allowlist, redirect rejection, credential and secret redaction, PEM private-key redaction, and S2S request verification.
- Standalone HTTP mode defaults the Host allowlist to loopback and rejects unexpected browser `Origin` values.
