# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Production-ready security implementation
- Comprehensive audit fixes and improvements

## [0.2.2] - 2026-12-12

### Fixed
- Keep open sessions registered, even when idle. Messages and pongs refresh activity. Cleanup removes expired, disconnected sessions and their room memberships together.
- Release thread pool slots on completion, error, panic or cancellation, including cancellation before the first poll.
- Bound each native WebSocket queue to 64 pending messages by default. Slow clients receive close code 1013 when possible. Set `RUSTY_SOCKS_OUTBOUND_CAPACITY` to change the limit or `RUSTY_SOCKS_OUTBOUND_OVERFLOW=drop_oldest` to discard older room chat messages first.
- Run all four WebSocket authentication tests against isolated local servers. Verify rejection and closure for invalid and expired tokens, and require a room list response in the messaging test.
- Propagate serialization and clock errors, handle missing TLS paths and use a one-entry cache when given a zero capacity.
- Build binaries on tag pushes and leave publication to the maintainer. Set `RUSTY_SOCKS_AUTO_RELEASE=true` in GitHub Actions variables to let the release job publish them automatically.

## [0.2.1] - 2026-12-12

### Changed
- Use SemVer ranges for all dependencies and retain minimum versions for security fixes.
- Support Chrono 0.4.41 and later 0.4.x releases. The `worker` crate requires at least 0.4.41, which rules out 0.4.39.

### Fixed
- Collect the `rusty_socks` binary (`rusty_socks.exe` on Windows) under a distinct release filename for each platform.

## [0.1.1] - 2025-06-09

### Added
- WebSocket server with room-based messaging
- JWT authentication with token revocation
- CSRF protection for WebSocket connections
- Multi-tier rate limiting system
- Unicode security validation (homograph, BiDi, control chars)
- XSS protection with comprehensive sanitization
- TLS support with certificate validation
- Security event logging and monitoring
- Production mode warnings and configuration validation
- Timing attack protection for authentication
- Message store with automatic cleanup
- IP-based connection limiting
- Configurable thread pool for performance
- Comprehensive test suite

### Security
- JWT and CSRF secret separation
- Constant-time comparisons for sensitive operations
- Certificate expiration monitoring
- Secure random token generation
- Protection against TOCTOU race conditions
- Input validation for all user content
- Security headers for HTTP responses
- Audit logging for all security events

### Changed
- Removed insecure default secrets (now requires environment configuration)
- Improved error handling with detailed logging
- Enhanced documentation with security guidelines

### Fixed
- Race conditions in room operations
- Memory leaks in message storage
- Timing attacks in token validation
- Unicode normalization attacks

[Unreleased]: https://github.com/asynq-eu/rusty-socks/compare/v0.2.2...HEAD
[0.2.2]: https://github.com/asynq-eu/rusty-socks/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/egdavid/rusty-socks/compare/v0.2.0...v0.2.1
[0.1.1]: https://github.com/egdavid/rusty-socks/releases/tag/v0.1.1
