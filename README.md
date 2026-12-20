# @dodgy-cloud/keycloak

Manage [Keycloak](https://www.keycloak.org/) from swamp through its Admin REST
API. The extension has six behavior types that share one client and one set of
connection settings:

| Type                             | Use it for                                                                                                                                  |
| -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `@dodgy-cloud/keycloak/identity` | One realm's users, groups and roles: create, update, enable/disable, passwords, required-action emails, sessions, membership, role mappings |
| `@dodgy-cloud/keycloak/realm`    | Realms themselves: list, read, create, patch settings, event capture, reading events, export, health                                        |
| `@dodgy-cloud/keycloak/clients`  | One realm's applications: OIDC and SAML clients, their flows and URIs, secrets, client scopes, protocol mappers                            |
| `@dodgy-cloud/keycloak/identity-providers` | One realm's external logins: OIDC, SAML and social providers, their secrets and login flows, linked users, provider mappers   |
| `@dodgy-cloud/keycloak/user-federation` | One realm's LDAP and Active Directory providers: connection and bind password, tests, user sync, attribute, group and role mappers |
| `@dodgy-cloud/keycloak/authentication` | How one realm's users sign in: login flows and their steps, which flow the realm and each client uses, required actions |

Every method records what it read or changed, so workflows can branch on the
result with CEL. Changes are idempotent: creating something that exists,
adding a member twice or granting a role already held is a no-op that still
records the current state. A rerun of `create_user` or `create_role` finishes
what an interrupted run started, adding the groups or composite roles it did
not get to. Deletes need a `confirm` argument that repeats the
name of what is deleted.

Tested against Keycloak 26.4. It should work with any version from 19 on (the
Quarkus distribution without `/auth`); for 16 and older, add `/auth` to `url`.

## Installation

```sh
swamp extension pull @dodgy-cloud/keycloak
```

## Credentials

Two ways to sign in; secrets always come from a vault.

**Client credentials (recommended for automation).** Create a confidential
client with _Service accounts_ on and the standard flow off, and give its
service account the `realm-management` client roles it needs (`manage-users`,
`view-users`, `manage-realm`, `view-events`, ... or `realm-admin`). For several
realms, create it in `master` and give it the `admin` role, or the
`<realm>-realm` client roles of each realm.

```sh
swamp vault put default KEYCLOAK_CLIENT_SECRET   # paste the client secret
swamp behavior create @dodgy-cloud/keycloak/identity sso-acme \
  --global-arg url=https://sso.example.com \
  --global-arg realm=acme \
  --global-arg clientId=swamp \
  --global-arg 'clientSecret=${{ vault.get(default, KEYCLOAK_CLIENT_SECRET) }}'
```

**Admin user and password (bootstrapping).** Before a service account exists,
sign in as an admin through `admin-cli` with the password grant. Setting
`username` switches to this grant.

```sh
swamp vault put default KEYCLOAK_ADMIN_PASSWORD
swamp behavior create @dodgy-cloud/keycloak/realm sso-admin \
  --global-arg url=https://sso.example.com \
  --global-arg realm=master \
  --global-arg username=admin \
  --global-arg 'password=${{ vault.get(default, KEYCLOAK_ADMIN_PASSWORD) }}'
```

| Global argument | Default     | Meaning                                                                             |
| --------------- | ----------- | ----------------------------------------------------------------------------------- |
| `url`           |             | Server address. Use https.                                                          |
| `realm`         |             | Realm the methods act on                                                            |
| `authRealm`     | `master`    | Realm the credentials belong to (set it to `realm` for a realm-local account)       |
| `clientId`      | `admin-cli` | Client the token is requested from                                                  |
| `clientSecret`  |             | Client secret; with no `username`, the client credentials grant is used             |
| `username`      |             | Admin user, for the password grant                                                  |
| `password`      |             | That user's password                                                                |
| `timeoutMs`     | `30000`     | Per-request timeout                                                                 |
| `maxRetries`    | `3`         | Retries for 429s, and for reads that hit a gateway error or dropped connection      |

All four types have a `credentials-valid` check that gets a token and reads the
realm.

## Identity: users, groups and roles

```sh
# Users
swamp behavior run sso-acme create_user --input user=alice --input email=alice@example.com \
  --input 'initialPassword=${{ vault.get(default, ALICE_INITIAL_PW) }}' --input 'groups=["/engineering"]'
swamp behavior run sso-acme update_user --input user=alice --input lastName=Smith
swamp behavior run sso-acme send_actions_email --input user=alice --input 'actions=["UPDATE_PASSWORD"]'
swamp behavior run sso-acme disable_user --input user=alice      # also ends their sessions
swamp behavior run sso-acme delete_user --input user=alice --input confirm=alice

# Groups (paths name nested groups)
swamp behavior run sso-acme create_group --input path=/engineering/platform --input createParents=true
swamp behavior run sso-acme add_user_to_group --input user=alice --input group=/engineering/platform
swamp behavior run sso-acme list_group_members --input group=/engineering/platform

# Roles
swamp behavior run sso-acme create_role --input name=app-admin \
  --input 'composites={"clientRoles": {"my-app": ["editor"]}}'
swamp behavior run sso-acme grant_roles --input group=/engineering/platform \
  --input 'realmRoles=["app-admin"]' --input 'clientRoles={"realm-management": ["view-users"]}'
```

| Method                                                            | What it does                                                                     |
| ----------------------------------------------------------------- | -------------------------------------------------------------------------------- |
| `list_users`                                                      | Users, optionally matching `search`, or only `enabled: true/false`               |
| `get_user`                                                        | A user with direct groups, role mappings and session count                       |
| `create_user`                                                     | Create with optional initial password, attributes, required actions and groups   |
| `update_user`                                                     | Username (`newUsername`), email, names, email-verified, attributes, required actions |
| `enable_user` / `disable_user`                                    | Turn sign-in on or off; disabling also ends sessions                             |
| `set_password`                                                    | Set a password (`newPassword`), temporary by default                             |
| `send_actions_email`                                              | Email a link for required actions (needs SMTP set up in the realm)               |
| `logout_user`                                                     | End all of a user's sessions                                                     |
| `delete_user`                                                     | Delete permanently (prefer `disable_user`)                                       |
| `list_groups`                                                     | Groups at every level with their paths; `search` and `under` filters             |
| `get_group` / `create_group` / `update_group` / `delete_group`    | Group CRUD; deleting removes subgroups too                                       |
| `list_group_members`, `add_user_to_group`, `remove_user_from_group` | Direct membership                                                              |
| `list_roles` / `get_role` / `create_role` / `delete_role`         | Realm roles, or a client's roles with `client: <clientId>`                       |
| `grant_roles` / `revoke_roles`                                    | Direct role mappings of a user or a group                                        |

Users are named by id, username or (when unique) email. Groups are named by
path (`/parent/child`; a bare name is a top-level group) or id. Client roles
are grouped by clientId: `{"my-app": ["editor"]}`.

**Things this does for you that Keycloak does not:**

- Keycloak replaces the whole user on update, clearing any field left out.
  `update_user`, `enable_user` and `disable_user` read the user first and
  send everything back, so only what you name changes.
- Since Keycloak 24, attributes the realm's user profile does not declare are
  silently dropped. `create_user` and `update_user` check the profile first and
  fail with an explanation instead.
- Methods refuse changes that would lock out the account the definition signs
  in as, when it lives in the realm being managed: disabling, deleting,
  logging out or re-passwording it; changing its username, email or required
  actions; removing it from a group; deleting or revoking roles from a group it
  gets roles through; deleting a role it holds. On the realm side,
  `patch_realm` refuses to disable that realm, or to require https on it while
  `url` is http. Pass `allowSelf: true` to do it anyway. The account is found
  by the token's `sub`, or by the configured username or email, since
  admin-cli tokens carry neither.
- `list_users` `search` matches anywhere in the name (Keycloak on its own
  matches only a prefix). `list_groups` `search` walks the group tree itself,
  because Keycloak's group search loses matches across pages.

## Clients: applications, secrets, scopes and mappers

```sh
swamp behavior create @dodgy-cloud/keycloak/clients sso-acme-apps \
  --global-arg url=https://sso.example.com --global-arg realm=acme \
  --global-arg clientId=swamp --global-arg 'clientSecret=${{ vault.get(default, KEYCLOAK_CLIENT_SECRET) }}'

swamp behavior run sso-acme-apps create_client --input client=portal \
  --input 'redirectUris=["https://portal.example.com/*"]' --input 'webOrigins=["+"]' --input pkceMethod=S256
swamp behavior run sso-acme-apps update_client --input client=portal --input 'addRedirectUris=["https://portal2.example.com/*"]'
swamp behavior run sso-acme-apps set_client_scope --input client=portal --input scope=offline_access --input type=optional
swamp behavior run sso-acme-apps set_protocol_mapper --input client=portal --input name=department \
  --input mapperType=oidc-usermodel-attribute-mapper \
  --input 'config={"user.attribute": "department", "claim.name": "department", "access.token.claim": "true"}'
swamp behavior run sso-acme-apps rotate_secret --input client=portal
```

| Method                                   | What it does                                                                                       |
| ---------------------------------------- | -------------------------------------------------------------------------------------------------- |
| `list_clients`                           | Clients, optionally whose clientId contains `search`; Keycloak's own are flagged `builtIn`         |
| `get_client`                             | Flows, URIs, PKCE, scopes, mappers and the service account's roles; never the secret              |
| `create_client`                          | OpenID Connect or SAML client (an existing clientId is recorded unchanged)                         |
| `update_client`                          | Only the settings named change; `addRedirectUris` / `removeRedirectUris` edit the list in place    |
| `delete_client`                          | Delete permanently, with `confirm`; Keycloak's own clients are refused                             |
| `get_secret` / `rotate_secret`           | Read, or replace, a confidential client's secret, storing it in the vault                          |
| `set_client_scope`                       | Make a scope `default` or `optional` for a client, or `none` to remove it                          |
| `set_protocol_mapper` / `remove_protocol_mapper` | Add a mapper, or change the named settings of an existing one                              |

Clients are named by clientId or internal id. Notes:

- `create_client` makes a **confidential** client with only the authorization
  code flow unless told otherwise. Keycloak's API on its own makes a public
  client with direct password grants on.
- Keycloak returns the client secret with every client. Records never hold
  it; `get_secret` and `rotate_secret` write it to a vault-backed field, so the
  record keeps only a `vault.get(...)` reference that other definitions can
  use.
- `set_client_scope` handles moving a scope between default and optional,
  which Keycloak otherwise ignores silently.
- `set_protocol_mapper` merges the settings you give with the mapper's
  current ones: Keycloak replaces the whole configuration on update, which
  would drop the defaults it added on create.
- The definition's own client (its `clientId` in its `authRealm`) cannot be
  disabled, switched between public and confidential, deleted, have its secret
  rotated, its scopes or mappers changed, or lose the grant it signs in with,
  unless you pass `allowSelf: true`.
- `delete_client` leaves the `secret-<clientId>` record and its vault entry in
  place; run `get_secret` again after recreating a client of the same name.
- Service-account roles are granted with the identity type:
  `grant_roles --input user=service-account-<clientId> ...`.

## Identity providers: external logins and their mappers

```sh
swamp behavior create @dodgy-cloud/keycloak/identity-providers sso-acme-idps \
  --global-arg url=https://sso.example.com --global-arg realm=acme \
  --global-arg clientId=swamp --global-arg 'clientSecret=${{ vault.get(default, KEYCLOAK_CLIENT_SECRET) }}'

swamp behavior run sso-acme-idps create_idp --input alias=corp --input providerId=oidc \
  --input 'displayName=Corp SSO' \
  --input discoveryUrl=https://login.corp.example.com/.well-known/openid-configuration \
  --input providerClientId=keycloak-acme \
  --input 'providerClientSecret=${{ vault.get(default, CORP_IDP_SECRET) }}' \
  --input syncMode=FORCE --input trustEmail=true
swamp behavior run sso-acme-idps set_idp_mapper --input alias=corp --input name=department \
  --input mapperType=oidc-user-attribute-idp-mapper \
  --input 'config={"claim": "department", "user.attribute": "department", "syncMode": "INHERIT"}'
swamp behavior run sso-acme-idps create_idp --input alias=github --input providerId=github \
  --input providerClientId=Iv1.abc --input 'providerClientSecret=${{ vault.get(default, GITHUB_OAUTH_SECRET) }}'
```

| Method                                   | What it does                                                                                       |
| ---------------------------------------- | -------------------------------------------------------------------------------------------------- |
| `list_idps`                              | Providers, optionally whose alias contains `search`                                                |
| `get_idp`                                | Settings, mappers, and the redirect URI to register at the provider; never the secret              |
| `create_idp`                             | `oidc`, `keycloak-oidc`, `saml` or a social provider (`google`, `github`, …); existing alias kept  |
| `update_idp`                             | Only the settings named change, including a new client secret; `removeConfig` drops settings       |
| `delete_idp`                             | Delete, with `confirm`; linked users stay but lose the link, and the count is recorded             |
| `list_linked_users`                      | Users who signed in through, or were linked to, a provider                                         |
| `set_idp_mapper` / `remove_idp_mapper`   | Map the provider's claims or SAML attributes to user attributes, roles and groups                  |

Notes:

- Pass `providerClientSecret` from a vault, as above. Keycloak never shows it
  again; records say only `hasClientSecret`.
- Keycloak replaces the whole provider on update. `update_idp` reads the
  provider first and sends it all back with only the named settings changed,
  so the stored secret and other settings survive.
- `discoveryUrl` reads endpoints from an OpenID Connect discovery document or
  SAML metadata. Keycloak fetches it, so it must be reachable from the
  Keycloak server. Settings you pass in `config` win over discovered ones.
- Register the record's `redirectUri` (and for SAML, `samlDescriptorUrl`) at
  the provider.
- Mapper types are checked against the ones the provider accepts; Keycloak
  itself stores any name and only fails at login.
- Login flows (`firstBrokerLoginFlow`, `postBrokerLoginFlow`) are checked to
  exist; Keycloak answers an unknown one with a bare server error.

## User federation: LDAP and Active Directory

```sh
swamp behavior create @dodgy-cloud/keycloak/user-federation sso-acme-ldap \
  --global-arg url=https://sso.example.com --global-arg realm=acme \
  --global-arg clientId=swamp --global-arg 'clientSecret=${{ vault.get(default, KEYCLOAK_CLIENT_SECRET) }}'

swamp behavior run sso-acme-ldap create_ldap --input provider=corp-ad --input vendor=ad \
  --input connectionUrl=ldaps://dc1.corp.example.com \
  --input 'bindDn=CN=keycloak,OU=Service Accounts,DC=corp,DC=example,DC=com' \
  --input 'bindCredential=${{ vault.get(default, LDAP_BIND_PASSWORD) }}' \
  --input 'usersDn=OU=Staff,DC=corp,DC=example,DC=com' --input searchScope=subtree \
  --input changedSyncPeriodSeconds=3600
swamp behavior run sso-acme-ldap sync_users --input provider=corp-ad --input mode=full
swamp behavior run sso-acme-ldap set_ldap_mapper --input provider=corp-ad --input mapper=groups \
  --input mapperType=group-ldap-mapper \
  --input 'config={"groups.dn": "OU=Groups,DC=corp,DC=example,DC=com"}'
swamp behavior run sso-acme-ldap sync_ldap_mapper --input provider=corp-ad --input mapper=groups
```

| Method                                   | What it does                                                                                       |
| ---------------------------------------- | -------------------------------------------------------------------------------------------------- |
| `list_federation`                        | LDAP and Kerberos providers, with their address, edit mode and last sync                           |
| `get_federation`                         | Settings and mappers; never the bind password                                                      |
| `create_ldap`                            | Test the connection and bind, then add the provider (an existing name is recorded unchanged)       |
| `update_ldap`                            | Only the settings named change; new connection settings or a new bind password are tested first   |
| `test_ldap`                              | Connect and bind with the stored settings; `failOnError` fails the run                             |
| `sync_users`                             | Import users now: `mode: full`, or `changed` since the last sync                                   |
| `delete_federation`                      | Delete, with `confirm`; imported users go with it unless `keepUsers: true`                         |
| `set_ldap_mapper` / `remove_ldap_mapper` | Map LDAP attributes, groups and roles; new mappers get the type's defaults                         |
| `sync_ldap_mapper`                       | Import a group or role mapper's groups or roles (`fromLdap`), or write them (`toLdap`)             |

Notes:

- Pass `bindCredential` from a vault, as above; records say only
  `hasBindCredential`. Keycloak connects to the directory itself, so
  `connectionUrl` must be reachable from the Keycloak server.
- `vendor` (`ad`, `rhds`, `tivoli`, `edirectory`, `other`) fills in the
  username, RDN and UUID attributes and object classes; the arguments of the
  same names override them. `editMode` defaults to `READ_ONLY`.
- Keycloak saves a provider update before checking it, and accepts one that
  removes a setting the provider cannot work without. `update_ldap` sends the
  whole provider back, refuses to remove `connectionUrl`, `usersDn`, the
  attribute settings, `editMode` or the bind password, and tests new
  connection settings before saving them (`test: false` skips the test). A
  new `connectionUrl` or `bindDn` needs `bindCredential` again: Keycloak
  does not reuse the stored password for them.
- Changing `uuidAttribute`, `usernameAttribute`, `usersDn`, `userFilter`,
  `searchScope` or `userObjectClasses` needs `confirm` naming the provider.
  A new `uuidAttribute` makes Keycloak delete every imported user, with its
  roles, groups and credentials, and import it again as a new user; a new
  `usernameAttribute` renames every user, so they sign in with a new name;
  the others delete imported users that no longer match.
- Deleting a provider deletes the users imported from it, with their role
  mappings and group memberships. `keepUsers: true` unlinks them first: they
  stay as local users but have no password until one is set, and a later
  provider cannot import a directory user whose name a local user holds
  (`sync_users` counts these as `failed`). Groups imported by a group mapper
  stay either way. The provider is disabled first: Keycloak answers a user
  listing by importing every directory user from an enabled provider, which
  would otherwise count, and keep, users who never signed in.
- A group mapper with `drop.non.existing.groups.during.sync` deletes every
  Keycloak group under its `groups.path` (by default the whole realm's top
  level) that the directory lacks. `sync_ldap_mapper` needs `confirm` naming
  the mapper to run one.
- `sync_users` refuses a disabled provider or one with `importUsers: false`,
  which Keycloak would skip while reporting "already in progress". A sync of
  a large directory can outlast `timeoutMs`; it keeps running in Keycloak.
- Keycloak's default "first name" mapper reads `cn`; point it at
  `givenName` with `set_ldap_mapper` if the directory has one.
- Disabling or deleting the provider the definition's own account comes from
  is refused unless `allowSelf: true`, and so is changing how its users are
  found. The username mapper cannot be removed or pointed elsewhere, and its
  `ldap.attribute` must stay the provider's `usernameAttribute` (change that
  with `update_ldap`; Keycloak updates the mapper to match).

## Authentication: login flows and required actions

```sh
swamp behavior create @dodgy-cloud/keycloak/authentication sso-acme-auth \
  --global-arg url=https://sso.example.com --global-arg realm=acme \
  --global-arg clientId=swamp --global-arg 'clientSecret=${{ vault.get(default, KEYCLOAK_CLIENT_SECRET) }}'

# Require OTP for everyone: copy the built-in browser flow, change the copy, bind it.
# The OTP Form must be REQUIRED too: as an ALTERNATIVE it offers no set-up to users without OTP.
swamp behavior run sso-acme-auth copy_flow --input flow=browser --input 'newName=browser with otp'
swamp behavior run sso-acme-auth set_step --input 'flow=browser with otp' \
  --input 'step=browser with otp Browser - Conditional 2FA' --input requirement=REQUIRED
swamp behavior run sso-acme-auth set_step --input 'flow=browser with otp' \
  --input 'step=OTP Form' --input requirement=REQUIRED
swamp behavior run sso-acme-auth bind_flow --input binding=browser --input 'flow=browser with otp'

# Send users of one app straight to the corporate identity provider.
swamp behavior run sso-acme-auth copy_flow --input flow=browser --input 'newName=intranet login'
swamp behavior run sso-acme-auth set_step --input 'flow=intranet login' \
  --input 'step=Identity Provider Redirector' --input 'config={"defaultProvider": "corp-sso"}'
swamp behavior run sso-acme-auth bind_flow --input binding=browser --input 'flow=intranet login' --input client=intranet

swamp behavior run sso-acme-auth set_required_action --input action=TERMS_AND_CONDITIONS \
  --input enabled=true --input defaultAction=true
```

| Method                        | What it does                                                                                                                                                                                                                            |
| ----------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `list_flows`                  | Top-level flows, where each is used, and the realm's flow for each binding                                                                                                                                                              |
| `get_flow`                    | Steps (as paths such as `forms > OTP Form`) with their settings, where the flow is used, and a safety assessment                                                                                                                        |
| `copy_flow` / `create_flow`   | Copy a flow (usually a built-in one) or create an empty one; an existing name is recorded unchanged                                                                                                                                     |
| `update_flow` / `delete_flow` | Rename (bindings follow) or describe a flow; delete one nothing uses, with `confirm`                                                                                                                                                    |
| `add_step`                    | Add an authenticator or sub-flow, optionally turned on (`requirement`), placed (`position`) and configured                                                                                                                              |
| `set_step`                    | Change a step's requirement, position or settings                                                                                                                                                                                       |
| `remove_step`                 | Remove a step; a sub-flow with steps in it needs `confirm` naming it                                                                                                                                                                    |
| `bind_flow`                   | Choose the realm's flow for `browser`, `directGrant`, `registration`, `resetCredentials`, `clientAuthentication`, `docker` or `firstBrokerLogin`; with `client`, that client's browser or direct grant override (`flow: ""` removes it) |
| `list_required_actions`       | Required actions: enabled, default for new users, order, settings; and unregistered ones                                                                                                                                                |
| `set_required_action`         | Turn one on or off, make it default for new users, move it, or change its settings (registering it if needed)                                                                                                                           |
| `list_step_types`             | Authenticators, form actions and client authenticators the server offers; with `provider`, its settings                                                                                                                                 |

Steps are named by display name, authenticator id, sub-flow alias or execution id; when a name is not unique in the
flow, pass `parent` (the sub-flow's alias, `""` for the top level) or the id.

Notes:

- **Every change to a flow in use is checked.** Keycloak accepts flows that sign people in without a password: with the
  Password step of a direct grant flow disabled, it issues tokens for any password. Before adding, changing, moving or
  removing a step, or binding a flow, the type works out every way through each flow the change reaches (the flow
  itself, and any flow using it as a sub-flow) as each of its uses runs it, and refuses a change that leaves a browser,
  direct grant, reset credentials or docker flow in use letting a user in by naming an account alone, or letting nobody
  in, unless `confirm` names the flow. `get_flow` records the result as `assessment`. The rules it follows, each seen
  on Keycloak 26.4:
  - REQUIRED and CONDITIONAL steps run in order, and when a level has any, its ALTERNATIVE steps are skipped: a
    conditional sub-flow added to the top of the browser flow turns off the cookie, the identity provider redirector
    and the login form. Otherwise one alternative is enough.
  - A conditional sub-flow runs only when its conditions hold, and never when none is enabled. A REQUIRED or
    ALTERNATIVE sub-flow ignores its conditions and runs for everyone. Both are warned about.
  - A second factor (OTP, WebAuthn, recovery codes) is no proof on its own in a browser flow: a REQUIRED one lets a
    user who has not set it up register a device on the spot, so a username form followed by an OTP form lets anyone
    in. An ALTERNATIVE one offers no set-up, which locks out users without it (warned about).
  - Browser steps fail in direct grant flows and direct grant steps in browser flows, so binding a flow where its
    steps cannot run is refused.
  - For client authentication, Keycloak runs only the first REQUIRED client authenticator, or else the alternatives,
    and public clients and clients with a secret need "Client Id and Secret": a change that stops it running is
    refused, since it would stop every such client, the admin console included.
  - Steps it does not know (custom authenticators) count as proof, so it flags only what it knows to be unsafe.
    Identity providers' first and post broker login flows are not checked; `get_flow` warns about `idp-auto-link`,
    which links a login through a provider to the local account with the same email without that account's password.
- Changing a flow this definition itself signs in through, in the realm it signs in to, is refused unless
  `allowSelf: true`: the client authentication flow (Keycloak checks the client on every grant, password grants
  included) and, with `username`, the direct grant flow. With it, the definition signs in again after the change, and
  undoes the change with the token it still holds if that fails. `remove_step` turns the step off and tests that
  before removing it; a step that cannot be turned off is not removed from such a flow.
- Keycloak resets fields left out of an update: a step without its priority moves to the top, a step's settings lose
  their name, and a required action loses its alias and name, after which the admin API cannot read, change or delete
  it. Every update here sends the whole object back. `list_required_actions` warns about actions already broken this way
  (`alias: null`).
- Keycloak also stores a requirement a step does not offer, a flow of the wrong kind in a binding, and settings on a
  step that has none; these are refused up front, and settings are checked against the provider's declared types before
  anything is written. Secret settings (such as a reCAPTCHA secret) are refused: set them in the admin console.
- Built-in flows cannot be deleted, renamed, or have steps added, removed or moved; their requirements and settings can
  be changed, but copying them first is safer. Keycloak adds most steps DISABLED, but those whose only choice is
  REQUIRED (Username Form, for one) already on, which `add_step` checks before adding. A step it adds and then cannot
  set up is removed again.
- A flow in use cannot be deleted, including one used as a sub-flow of another (deleting that breaks the realm's flow
  listing); `delete_flow` names its users. Identity providers' first and post broker login flows are set with
  `update_idp` of the identity-providers type. `patch_realm` refuses the realm's flow binding keys and points here.
- OTP and WebAuthn policies are realm settings: set them with `patch_realm`, e.g.
  `patch={"otpPolicyDigits": 8, "otpPolicyPeriod": 30}` or `{"webAuthnPolicyUserVerificationRequirement": "required"}`.

## Realm: settings, events, export, health

Methods act on the definition's realm; pass `realmName` to act on another.

```sh
swamp behavior run sso-admin create_realm --input realmName=acme --input displayName="Acme"
swamp behavior run sso-admin patch_realm --input realmName=acme --input dryRun=true \
  --input 'patch={"bruteForceProtected": true, "passwordPolicy": "length(12) and notUsername", "smtpServer": {"host": "smtp.example.com", "from": "sso@example.com"}}'
swamp behavior run sso-admin set_events_config --input realmName=acme \
  --input eventsEnabled=true --input adminEventsEnabled=true
swamp behavior run sso-admin list_events --input realmName=acme --input 'types=["LOGIN_ERROR"]'
swamp behavior run sso-admin health_check --input managementUrl=http://keycloak:9000 --input failIfUnhealthy=true
```

| Method              | What it does                                                                                                      |
| ------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `list_realms`       | Realms the credentials can see                                                                                    |
| `get_realm`         | Main settings (login, brute force, password and OTP policy, token lifespans, SMTP, events) plus the full representation, secrets redacted |
| `create_realm`      | Create a realm (an existing one is recorded unchanged)                                                            |
| `patch_realm`       | Change settings, recording before and after; `dryRun` to preview                                                  |
| `set_events_config` | Turn login and admin event storage on or off; event types, expiry, listeners                                      |
| `list_events`       | Stored login events (`kind: user`) or admin events (`kind: admin`), newest first                                  |
| `export_realm`      | Partial export to a JSON file (Keycloak masks secrets in it)                                                      |
| `health_check`      | OpenID discovery, token, admin API, server version, and `/health/ready` when `managementUrl` is given              |

`patch_realm` checks every key against the live realm: unknown keys (typos)
and wrong types fail before anything is sent, and collections with their own
endpoints (users, clients, roles, groups, flows, ...) are refused. Nested
objects such as `smtpServer` are merged, so setting `smtpServer.host` keeps the
stored SMTP password. Pass `allowUnknownKeys: true` for settings the realm does
not report yet (unset ones). It cannot clear a setting (`null`, or an empty
object): Keycloak ignores those in a realm update, so they are refused rather
than recorded as changes. After the change it re-reads the realm, warns about
any value Keycloak did not keep, and lists them under `notKept`.

## Using results in workflows

```yaml
steps:
  - name: check
    task: { type: behavior, behavior: sso-admin, methodName: health_check }
  - name: page-oncall
    dependsOn: [{ step: check, condition: { type: succeeded } }]
    # A truthy guard skips the step: skip while Keycloak is healthy.
    guard: ${{ data.latest("sso-admin", "health-master").attributes.healthy }}
    task: { type: behavior, behavior: oncall, methodName: page }
```

Record names: `user-<username>`, `client-<clientId>`, `secret-<clientId>`, `idp-<alias>`, `linked-idp-<alias>`, `federation-<name>`, `sync-<name>`, `ldap-test-<name>`, `flow-<alias>`, `deleted-flow-<alias>`, `group-<path parts joined by .>`,
`role-realm.<name>`, `role-client.<clientId>.<name>`, `realm-<realm>`,
`change-<realm>`, `health-<realm>`, `events-user-<realm>`,
`events-admin-<realm>`, and `users-list`, `groups-list`, `roles-list`,
`flow-list`, `required-actions`, `step-types` for listings. Characters other than lower-case letters, digits and a few safe
ones are %-escaped (upper case too, so names that differ only in case stay
apart on macOS and Windows): group `/Engineering` is `group-%45ngineering`.

## Development

`dev/up.sh` starts a disposable Keycloak 26.4 in podman on
http://127.0.0.1:18180 (admin / admin) with a `swamp` service-account client
(secret `swamp-dev-secret`) and the management interface on
http://127.0.0.1:19100, and an OpenLDAP beside it that Keycloak reaches as
`ldap://swamp-ldap-dev:389` (bind `cn=admin,dc=example,dc=org` with
`dev-ldap-secret`; users alice, bob and carol, password `password`, and group
engineers). `NO_LDAP=1` skips the directory. `dev/down.sh` removes both.

```sh
deno task check && deno task lint && deno task test
```

## License

MIT
