# Security Policy

## Reporting a Vulnerability

Do not open public issues for security defects.
Report vulnerabilities privately through GitHub Security Advisories on this repository.

## Security Controls

- Zero third-party Python runtime packages (`dependencies = []`).
- Pure Safe Rust worker (`#![forbid(unsafe_code)]`) compiled with zero external crates.
- Fail-closed pre-parse guard rejecting Unicode BiDi control characters (`U+202A..U+202E`, `U+2066..U+2069`) and NUL bytes.
- Hard `4 MiB` (`4,194,304` bytes) payload cap across CLI files, stdin pipes, Rust IPC, and MCP lines.
- Constant-time hexadecimal digest comparisons (`hmac.compare_digest` in Python and XOR byte accumulation in Rust).
- RFC-6962 `0x00` leaf and `0x01` assertion domain separation across capture-manifest ingredient bindings.
- Subprocess execution enforces `shell=False`, bounded stdin bytes, and explicit execution timeouts.
