# Layer 3 - Identity, Proxy and PKI

## Front door

```mermaid
flowchart LR
  C["Client on LAN / Tailscale"] --> NPM["Nginx Proxy Manager (TLS termination)"]
  NPM --> A["Authentik SSO (forward auth / OIDC)"]
  NPM --> S["Internal service (*.home)"]
  A --> S
  CA["step-ca internal PKI"] -- "internal certificates" --> NPM
```

| Component | Role |
|---|---|
| **Nginx Proxy Manager** | Single reverse-proxy front door for internal `*.home` services; terminates TLS with certificates from the internal CA; strict per-guest firewall rules limit which backends it can reach |
| **Authentik** | Central SSO / identity provider. Services use OIDC or forward-auth through NPM. Loki and network monitoring are fronted by SSO |
| **step-ca** | Internal certificate authority issuing certificates for internal services, with automated renewal so internal TLS never expires |
| **Vaultwarden** | Self-hosted password manager behind Authentik SSO |
| **PAM broker** | Privileged access management broker for administrative access to sensitive systems such as TrueNAS; reachable only from the admin workstation |
| **Tailscale router** | Subnet router for remote access (see Layer 1) |
| **Portainer** | Container management UI for Docker environments across hosts |

All of these run as unprivileged LXCs on the Servers VLAN (20), the documented exception to the Apps-VLAN rule, because they must reach services on other networks.

## Public exposure

- There is no owned public domain. The few services intentionally reachable from the internet are published through **Tailscale Funnel**, with sign-ups disabled.
- Private services such as Paperless-ngx are internal only and not exposed through Tailscale.
- A public, static, sanitized **status page** is hosted on GitHub Pages. It is updated by an hourly one-way push and has no connection back into the home network. Services appear under generic names. The sunset FreePBX phone system is no longer listed.
