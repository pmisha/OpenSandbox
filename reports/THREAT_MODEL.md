# OpenSandbox Threat Model

## 1. System Overview and Trust Boundaries

OpenSandbox provides isolated environments for executing untrusted code, commands, and workloads (such as AI-generated code or browser automation). The system consists of the following key trust boundaries:

1.  **Client <-> Control Plane (FastAPI Server):**
    *   Clients (SDKs, CLI, MCP) communicate with the Control Plane over HTTP/REST.
    *   *Trust Level:* Clients are untrusted or partially trusted (authenticated via API keys). The Control Plane must validate all inputs and enforce authorization.

2.  **Control Plane <-> Runtime Backends (Docker/Kubernetes):**
    *   The FastAPI server sends commands to the underlying container orchestration systems (Docker daemon or Kubernetes API).
    *   *Trust Level:* High trust. The Control Plane assumes the orchestration system acts faithfully.

3.  **Control Plane <-> Sandbox Data Plane (execd, egress):**
    *   The Control Plane provisions the sandbox and may proxy traffic or send execution commands.
    *   *Trust Level:* The Sandbox Data Plane operates within the untrusted environment. It must be isolated from the host and control plane.

4.  **Sandbox Data Plane (Untrusted Workload) <-> Host System:**
    *   The user's code, scripts, or applications run inside the sandbox container.
    *   *Trust Level:* Zero trust. The workload is completely untrusted and malicious. The sandbox (Docker/K8s + secure runtimes like gVisor/Kata) must prevent escape.

5.  **Sandbox Data Plane <-> External Network:**
    *   The sandbox attempts to access external resources (e.g., downloading dependencies, C2 communication).
    *   *Trust Level:* Untrusted. Egress traffic must be filtered and monitored by the `egress` component.

## 2. Key Assets

*   **Host System/Node:** The underlying infrastructure running Docker or Kubernetes. Compromise means full sandbox escape.
*   **Control Plane (Server Database & Config):** Contains metadata, configurations, and potentially secrets/API keys. Compromise allows manipulating all sandboxes.
*   **Other Sandboxes:** Tenant isolation. A malicious workload in Sandbox A must not access or affect Sandbox B.
*   **Internal Network:** The internal cluster network or host network. Sandbox workloads should not have unrestricted access to internal services.

## 3. Potential Threat Actors

*   **Malicious User/Tenant:** A user who legitimately creates a sandbox but intentionally runs exploits to break out, elevate privileges, or attack other infrastructure.
*   **Compromised AI Agent/Workload:** An AI agent that has been manipulated (e.g., via prompt injection) to execute malicious commands within the sandbox.
*   **External Attacker:** An attacker targeting exposed Control Plane APIs or the internal network if exposed.

## 4. Threat Scenarios (STRIDE)

| Threat Category (STRIDE) | Description | Potential Attack Vector |
| :--- | :--- | :--- |
| **Spoofing** | Forging identity to access other sandboxes or APIs. | - Forging `X-EXECD-ACCESS-TOKEN`.<br>- Bypassing Control Plane API key authentication. |
| **Tampering** | Modifying system configuration, sandbox state, or logs. | - Modifying the `execd` binary or egress sidecar configuration from within the sandbox.<br>- Tampering with server SQLite database. |
| **Repudiation** | Actions performed without proper logging or attribution. | - Exploiting race conditions or logic bugs where actions are not logged by the Control Plane or `execd`. |
| **Information Disclosure** | Unauthorized access to data. | - Sandbox workload reading host files (e.g., via misconfigured host mounts).<br>- Leaking environment variables or secrets from the Control Plane to the sandbox.<br>- SSRF via Control Plane APIs. |
| **Denial of Service (DoS)** | Exhausting resources to make the system unavailable. | - Sandbox workload consuming unbounded CPU/Memory/Disk/Network, crashing the node.<br>- Control Plane API DoS (e.g., creating thousands of sandboxes rapidly). |
| **Elevation of Privilege** | Gaining higher access rights than intended. | - **Sandbox Escape:** Exploiting Docker/Kubernetes or kernel vulnerabilities to gain root on the host.<br>- Exploiting `execd` running as root within the sandbox.<br>- RBAC misconfigurations in Kubernetes controllers. |

## 5. Focus Areas for Review

Based on this model, the security review will focus on:
1.  **Sandbox Isolation & Escape Vectors:** Reviewing Docker/Kubernetes configuration generation (e.g., privileged mode, capabilities, mounts) in `server/services/k8s/` and Docker service implementations.
2.  **API Security:** Reviewing FastAPI routes in `server/api/` for injection, SSRF, broken access control, and logic flaws.
3.  **Data Plane Agent Security (`execd`):** Reviewing `components/execd/` for command injection, path traversal, or privilege escalation vulnerabilities, as it exposes an API *inside* the untrusted environment.
4.  **Network Egress Filtering:** Reviewing `components/egress/` logic to ensure malicious workloads cannot bypass network policies.
