# OpenSandbox Security Vulnerability Report

## 1. Executive Summary
This report details the findings from a security review of the OpenSandbox repository. The review focused on identifying vulnerabilities related to isolation bypasses, privilege escalation, injection flaws, and logical bypasses in both the control plane (FastAPI) and the sandbox data plane (Go components).

## 2. Methodology
The assessment was performed using:
- **Architectural & Logic Review:** Manual code inspection of `server/`, `components/execd/`, and `components/egress/`.
- **Static Application Security Testing (SAST):**
  - Python: `bandit` (run against `server/`)
  - Go: `gosec` (run against `components/execd/` and `components/egress/`)
- **Threat Modeling:** Development of a threat model mapping trust boundaries and attack vectors (see `reports/THREAT_MODEL.md`).

## 3. Key Findings

### 3.1. Path Traversal & Arbitrary File Access in `execd` (High Severity)
- **Component:** `components/execd` (Data Plane)
- **Files:** `pkg/web/controller/filesystem.go`, `pkg/web/controller/filesystem_upload.go`, `pkg/web/controller/filesystem_download.go`
- **Description:** The `execd` daemon exposes a filesystem API inside the sandbox. Static analysis (gosec) and manual review identified multiple points where user-controlled paths are passed to `os.Open`, `os.Create`, and `filepath.Walk` without sufficient canonicalization checks to ensure they remain within a restricted directory or namespace, leading to potential path traversal (`../`) vulnerabilities.
- **Impact:** While the `execd` daemon runs inside the sandbox, path traversal could allow a malicious tenant to read or overwrite sensitive files belonging to the `execd` runtime itself, or bypass intended directory restrictions if `execd` is configured with a specific working directory scope.
- **Mitigation:** Implement strict path canonicalization. Use `filepath.Clean` and ensure the resulting absolute path is strictly prefixed by the intended base directory using `strings.HasPrefix`.

### 3.2. Potential Server-Side Request Forgery (SSRF) / Open Redirect via Server Proxy (Medium Severity)
- **Component:** `server` (Control Plane)
- **File:** `server/opensandbox_server/api/proxy.py`
- **Description:** The control plane proxy routes requests to the sandbox `execd` endpoint. The `_build_proxy_target_url` function constructs the target URL using `full_path` from the client request. If `full_path` is not properly sanitized, an attacker might be able to manipulate the URL structure (e.g., via URL encoding or path traversal characters) to cause the proxy to forward requests to unintended internal endpoints or bypass proxy restrictions.
- **Impact:** An attacker could potentially probe internal services within the Kubernetes cluster or the host network where the control plane is deployed, bypassing network isolation.
- **Mitigation:** Strictly validate and sanitize the `full_path` parameter. Ensure it cannot contain `../` sequences or URL-encoded characters that alter the intended proxy destination.

### 3.3. Command Execution Variable Subprocess (Medium Severity)
- **Component:** `components/execd`
- **Files:** `pkg/runtime/command.go`, `pkg/runtime/bash_session.go`
- **Description:** The `execd` runtime executes user-provided code by passing it to a shell: `exec.CommandContext(ctx, shell, "-c", request.Code)`. While the primary purpose of `execd` is to execute arbitrary code, passing it directly via `-c` without an interactive shell or script file can lead to complex escaping issues and unintended command interpretation.
- **Impact:** This is largely expected behavior as the sandbox is designed for code execution. However, if the control plane or other integrations inject variables into this execution flow, it could lead to command injection in unexpected contexts.
- **Mitigation:** Ensure that any system-level commands executed by `execd` internally (not user code) use parameterization (e.g., `exec.Command("ls", "-l", path)` instead of `exec.Command("sh", "-c", "ls -l " + path)`). For user code execution, ensure robust process isolation limits the blast radius.

### 3.4. Integer Overflow in Telemetry System (Low/Medium Severity)
- **Component:** `components/execd`
- **File:** `pkg/telemetry/system.go`
- **Description:** `gosec` flagged integer overflow conversions from `uint64` to `int64` when collecting system metrics (e.g., CPU, Memory).
- **Impact:** If system metrics reach extremely high values, the overflow could cause negative metric values or panics, leading to a denial of service of the telemetry subsystem.
- **Mitigation:** Use safe integer conversions or utilize libraries designed to handle large counter types safely.

### 3.5. Hardcoded Credentials and Tokens (Low Severity)
- **Component:** `server/` and `components/execd/`
- **Description:** Bandit and gosec identified several instances of hardcoded strings resembling tokens (e.g., `opensandbox.io/egress-auth-token`, `OPENSANDBOX_EGRESS_TOKEN`).
- **Impact:** These appear to be header names or environment variable keys rather than actual secret values. However, it's recommended to ensure no actual secret defaults exist in the codebase.
- **Mitigation:** Verify these are constants for keys/headers and not default secret values.

## 4. Architectural Security Observations

### 4.1. Network Egress Isolation
The `egress` component utilizes a sidecar approach with `nftables` or DNS filtering. This is a robust approach, but relies heavily on the correct configuration of Kubernetes networking and dropping `NET_ADMIN` capabilities from the main sandbox container. If a sandbox gains elevated capabilities, it could reconfigure the network namespace to bypass the egress proxy.

### 4.2. Secure Runtimes
The architecture supports secure runtimes like Kata Containers and gVisor. Using these is critical for untrusted AI workloads, as standard Docker/Kubernetes namespaces do not provide sufficient isolation against determined kernel exploits. The control plane correctly allows specifying these runtimes.

## 5. Conclusion
The OpenSandbox architecture demonstrates a strong focus on isolation and security, properly separating the control plane from the untrusted data plane. The most critical areas for immediate remediation are path traversal vulnerabilities in the `execd` filesystem API and ensuring robust URL sanitization in the control plane proxy to prevent SSRF.
