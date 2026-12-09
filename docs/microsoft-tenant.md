# Microsoft 365 tenant connection and "Sign in with Microsoft"

Optional. Without it, the portal works as before, using only public sources. When it is set up, the portal can:

| Part | What it does | Graph / API permission (application, admin consent) |
|---|---|---|
| Service health | Active and past incidents and advisories of **your** tenant; *Microsoft 365 Tenant* page, dashboard, digest | `ServiceHealth.Read.All` (Microsoft Graph) |
| Message center | Planned changes, major changes and the "act by" date; *Microsoft 365 Tenant* page, digest | `ServiceMessage.Read.All` (Microsoft Graph) |
| Deployed versions from Intune | Fills "Deployed versions" for products set to *Intune*: OS builds of managed devices and versions of discovered apps, with a device count per version. Vulnerability matches can then be confirmed or ruled out without typing versions | `DeviceManagementManagedDevices.Read.All` (Microsoft Graph) |
| Defender vulnerability exposure | Which CVEs Microsoft Defender sees on your devices. Adds a device count to each CVE and an *On my devices* filter, and confirms the matching product | `Vulnerability.Read.All` (**WindowsDefenderATP** API). Needs Defender for Endpoint P2 or Defender Vulnerability Management |
| Sign in with Microsoft | Entra ID login, with roles taken from app roles | none: OpenID Connect (`openid profile email`) |

All access is **read-only**. The portal stores only these things:
- The text of service messages.
- Version strings with device counts.
- For each CVE: a device count, product names and KB numbers.

It does **not** store device names, user names or other personal data from Intune or Defender. The Defender sync is off by default.

## 1. App registration

1. Go to **Entra admin center → App registrations → New registration**.
   - Name: e.g. *Microsoft Intelligence Portal*.
   - Supported account types: *Accounts in this organizational directory only* (single tenant).
   - Redirect URI: platform **Web**, `https://<your-portal-address>/api/auth/entra/callback`. You only need this for sign-in.
2. Note the **Directory (tenant) ID** and the **Application (client) ID**.
3. Go to **Certificates & secrets → New client secret**.
   - Copy the *Value* (not the ID) and store it only in the server's `.env`.
   - Note the expiry date. The portal stops collecting tenant data when the secret expires: *Test connection* and the collection history show the error.
4. Go to **API permissions → Add a permission**. Add only the parts you want:
   - **Microsoft Graph → Application permissions:** `ServiceHealth.Read.All`, `ServiceMessage.Read.All`, `DeviceManagementManagedDevices.Read.All`.
   - **APIs my organization uses → WindowsDefenderATP → Application permissions:** `Vulnerability.Read.All`.
   - Then select **Grant admin consent**.

## 2. Server configuration

Add these lines to `.env` on the server (never to Git):

```dotenv
MS_TENANT_ID=00000000-0000-0000-0000-000000000000
MS_CLIENT_ID=00000000-0000-0000-0000-000000000000
MS_CLIENT_SECRET=<secret value>
```

Apply the change with `./scripts/update-standalone.sh` (or `docker compose up -d`). Then go to **Settings → Microsoft 365 tenant**:

- Switch the parts on or off. Defender is off until you switch it on.
- Select **Test connection**. Each part is tested on its own. A missing permission is named in the error.

The data arrives with the next collection run (daily, or **Run collection now**). The run shows these steps:
- `m365-service`
- `intune`
- `defender`
- `nvd-defender`: fetches NVD details for CVEs Defender reports that the portal did not know yet.

## 3. Deployed versions from Intune

On **Monitored Products**, edit a product, switch on **Take deployed versions from Intune**, and enter patterns, one per line:

- `os:Windows` reads `osVersion` of managed Windows devices.
  - Only builds of this product's release lines are kept. For example, *Windows 11 24H2* keeps `10.0.26100.*` and ignores Windows 10 builds.
  - The release lines come from MSRC fixed builds, so the product needs MSRC patterns and some collected MSRC data.
- Anything else is a name pattern (`*` wildcard) for Intune's **discovered apps**, e.g. `Google Chrome`, `Mozilla Firefox*` or `7-Zip*`.

Each run replaces the product's deployed versions with the 50 most common versions it finds. The product card shows each version with its number of devices.

## 4. Sign in with Microsoft (optional)

1. In the app registration, go to **App roles → Create app role** twice. Allowed member types: *Users/Groups*.
   - Value `Portal.Admin`: full access.
   - Value `Portal.Reader`: read-only. Readers can mark news read and bookmark it, but cannot change products, sources, triage or settings.
2. Go to **Enterprise applications → (the app) → Properties** and set **Assignment required = Yes**.
3. Under **Users and groups**, assign people or groups to a role.
   - Users without one of the two roles are refused, even if assignment is not required.
4. Make sure the portal is served over **HTTPS**. Entra accepts plain `http` redirect URIs only for `localhost`.
   - On the standalone VM, see [https-standalone.md](https-standalone.md).
   - Behind Coolify, HTTPS is already handled.
5. Add these lines to `.env`:

   ```dotenv
   ENTRA_LOGIN=true
   ENTRA_REDIRECT_URI=https://<your-portal-address>/api/auth/entra/callback
   # Optional, if your role values differ:
   # ENTRA_ADMIN_ROLE=Portal.Admin
   # ENTRA_READER_ROLE=Portal.Reader
   ```

`ENTRA_REDIRECT_URI` must match the URI registered in step 1 exactly.

The login page then shows **Sign in with Microsoft**.

How the sign-in works:
- It uses the authorization code flow with PKCE, a nonce and a signed state cookie.
- The ID token is checked against your tenant's signing keys, the issuer, the audience and the tenant ID.
- The role is read again at every sign-in. Removing a person's role in Entra takes effect at their next sign-in. Existing portal sessions run until they expire or the person signs out.
- The local `admin` account keeps working as break-glass access. Keep its password in your password manager.

## Troubleshooting

| Symptom | Cause |
|---|---|
| *Test connection*: `403` with a permission name | The permission is missing or admin consent was not granted (step 1.4) |
| *Test connection*: `401` / `invalid_client` | Wrong client ID or secret, or the secret has expired |
| Defender: `403` although the permission is granted | The tenant has no Defender for Endpoint P2 or Defender Vulnerability Management licence |
| Login: "Your account has no access to the portal" | Assign `Portal.Admin` or `Portal.Reader` (step 4.3) |
| Login: `AADSTS50011` redirect URI mismatch | `ENTRA_REDIRECT_URI` and the URI in the app registration differ (scheme, host, port, path) |
| Login: "A local account with the same user name exists" | A local portal user has the same user name as the Microsoft account. Rename or delete the local user |

Note: the Defender endpoint (`api.security.microsoft.com`, token scope `https://api.securitycenter.microsoft.com/.default`) follows Microsoft's documentation. It has only been tested against recorded responses, not a live tenant. Use *Test connection* to check it.
