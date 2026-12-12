# Azure DevOps Authentication

Microsoft is retiring global Personal Access Tokens (PATs) in Azure DevOps. `jarvinn` supports organization-scoped PATs stored in the OS secure store (macOS Keychain) or provided via organization-scoped environment variables, with strict origin validation so credentials are never forwarded to untrusted or plaintext hosts.

## Option 1 — OS Secure Store (Recommended)

Never pass a PAT on the command line (`argv` is visible to other processes). Pipe it via `--input -` or read it from a restricted file:

```sh
printf '%s' "$ORG_SCOPED_PAT" | jarvinn auth set https://dev.azure.com/myorg --input -
```

Or use the helper script, which reads the token silently and neutralizes stale plaintext `AZURE_DEVOPS_EXT_PAT*` assignments in local shell profiles:

```sh
scripts/update-azdo-token.sh --org https://dev.azure.com/myorg --check --project "MyProject"
```

Verify origin binding without sending a network request:

```sh
jarvinn auth check https://dev.azure.com/myorg \
  --origin https://dev.azure.com/myorg \
  --url https://dev.azure.com/myorg/_apis/projects
```

Because each credential can be keyed by organization URL (`https://dev.azure.com/<org>`), multiple organizations can hold separate org-scoped PATs without colliding.

## Option 2 — Environment Variables (CI / Scripts)

For scripts and CI runners, `jarvinn` resolves a PAT from the environment, preferring an organization-scoped variable over the global fallback:

| Variable | Scope |
|---|---|
| `AZURE_DEVOPS_EXT_PAT_<ORG>` | That organization only (e.g. `AZURE_DEVOPS_EXT_PAT_MY_ORG`) |
| `AZURE_DEVOPS_EXT_PAT` | Global fallback for a single organization |
| `JARVINN_AZDO_CREDENTIAL_ORIGIN` | Optional trusted origin override (defaults to `https://dev.azure.com`) |

`<ORG>` is the organization slug uppercased with non-alphanumeric characters replaced by `_` (for example, `https://dev.azure.com/my-org` maps to `AZURE_DEVOPS_EXT_PAT_MY_ORG`).

## Resolution Order & Origin Safety

Credential resolution is centralized in `src/cred.zig`, `src/providers.zig`, and `src/main.zig`:

1. Validate that the target request origin matches the trusted origin (`https://dev.azure.com` or `JARVINN_AZDO_CREDENTIAL_ORIGIN`) over HTTPS. Plaintext HTTP and mismatched origins never receive credentials.
2. `AZURE_DEVOPS_EXT_PAT_<ORG>` environment variable.
3. `AZURE_DEVOPS_EXT_PAT` environment variable.
4. Secure store entry keyed by the organization URL (`https://dev.azure.com/<org>`).
5. Secure store fallback entry keyed by `azdo`.

Example read-only check:

```sh
jarvinn ops ci azdo list --org https://dev.azure.com/myorg --project myproj --limit 5
```
