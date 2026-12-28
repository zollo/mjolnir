---
order: 40
---

# Single sign-on

Each tenant can connect one OpenID Connect provider, such as Microsoft Entra, Okta, Google or Keycloak. People then sign in there, two-factor and all, and their groups decide their roles in Mjolnir.

In production Mjolnir only talks to providers over `https`, and [its own address](../install/going-live.md#choose-your-addresses) should be `https` too.

## Set it up

1. Open **Access, Single sign-on, Set up** and copy the **redirect URI**.
2. Register Mjolnir with your provider as a web application with that address.
3. Fill in the issuer, client ID and client secret you get from the provider.
4. Name the token claim that carries people's groups or roles, and say what each is worth under **Who gets which roles**.
5. Try it in a private window: choose **Use single sign-on** and enter the tenant's short name as the organization.

Someone without any role can't sign in. **Everyone who can sign in gets** gives roles to all of them, so leave it empty unless your provider already limits who can use Mjolnir.

+++ Microsoft Entra
1. Under *App registrations*, create a registration with the redirect URI as a *Web* address, and add a client secret.
2. Under *App roles*, create roles such as `Mjolnir.Admin`, `Mjolnir.Issuer` and `Mjolnir.Auditor`.
3. In the matching *Enterprise application*, assign people or groups to them. Turn on *Assignment required* to keep everyone else out.
4. In Mjolnir, use the issuer `https://login.microsoftonline.com/<directory ID>/v2.0`, with your own directory's ID and not `common`. Leave the claim set to `roles`, and map each app role.
+++ Keycloak
1. Create an OpenID Connect client with *Client authentication* on and the redirect URI as a valid redirect address.
2. Add a *Group Membership* mapper to the client's scope, with `groups` as the token claim name, and *Add to ID token* on.
3. In Mjolnir, use the issuer `https://<keycloak>/realms/<realm>` and the claim `groups`. With *Full group path* on, group names start with a `/`.
+++ Others
Use the issuer exactly as the provider writes it in `<issuer>/.well-known/openid-configuration`. The claim has to be in the ID token, at its top level; `groups` is a common name. Many providers only include it once you configure that.
+++

If your provider's certificate comes from a private CA, point `SSL_CERT_FILE` in the backend at a bundle that includes it.

## Good to know

- Roles are read again at every sign-in. Someone who loses a group at the provider keeps their Mjolnir roles until their session ends, after 8 hours at most by default. **Disable** the person to stop them at once.
- Saving new settings signs out everyone else who uses single sign-on.
- People appear under **Access** after they sign in once.
- Keep one local administrator account, in case the provider is down or the settings are wrong.

## When it doesn't work

The sign-in page only says roughly what went wrong. Details are in the backend's log, after `Sign-in failed`.

| The page says | Look at |
|---|---|
| Nobody has given you access to Mjolnir yet | The claim name and the group names. They must match exactly |
| There is a problem with the identity provider | The log. Often an expired client secret or an unreachable provider |
| Single sign-on isn't set up for that organization | The tenant's short name, and whether single sign-on is turned on |
| That sign-in took too long | Cookies, or whether people open Mjolnir at the address it is configured with |
