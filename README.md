[![mindtwo GmbH](https://www.mindtwo.de/downloads/doodles/github/repository-header.png)](https://www.mindtwo.de/)

<div align="center">
  <p align="center">
    <img src="https://img.shields.io/github/check-runs/mindtwo/laravel-identity/master">
    <img src="https://img.shields.io/badge/php-%3E%3D%208.4-8892BF.svg">
    <img src="https://img.shields.io/badge/laravel-13-FF2D20.svg">
  </p>

  <strong>
    <h2 align="center">Laravel Identity</h2>
  </strong>

  <p align="center">
    The missing OIDC identity layer for Laravel Passport
  </p>
</div>
<br />

## Table of Contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Endpoints](#endpoints)
- [Logout](#logout)
    - [RP-Initiated Logout](#rp-initiated-logout)
    - [Front-Channel Logout](#front-channel-logout)
- [Configuration](#configuration)
- [Subject Types](#subject-types)
- [Signing Keys and Rotation](#signing-keys-and-rotation)
- [First-Party Clients](#first-party-clients)
- [Events](#events)
- [Extension Points](#extension-points)
- [Token Introspection](#token-introspection)
- [Testing](#testing)
- [License](#license)



## Features

Laravel Identity is an OpenID Connect (OIDC) identity layer for [Laravel Passport](https://laravel.com/docs/passport). It turns a Passport OAuth2 server into a 
spec-compliant OpenID Provider (OP) by adding ID tokens, a UserInfo endpoint, discovery, JWKS, token introspection, 
and both front-channel and RP-initiated logout.

Implemented specifications:

- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)
- [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html)
- [OAuth 2.0 Token Introspection (RFC 7662)](https://datatracker.ietf.org/doc/html/rfc7662)
- [OpenID Connect Front-Channel Logout 1.0](https://openid.net/specs/openid-connect-frontchannel-1_0.html)
- [OpenID Connect RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)

## Requirements

- PHP 8.4+
- Laravel 13 / Passport 13

## Installation

```bash
composer require mindtwo/laravel-identity
```

Run Passport's installer first (if you have not already), then publish this package's migrations and run 
them. The migrations create `oidc_sessions` and alter Passport's client, access token, and refresh token tables.

```bash
php artisan passport:install
php artisan vendor:publish --tag=identity-migrations
php artisan migrate
```

Publish the config if you need to change defaults:

```bash
php artisan vendor:publish --tag=identity-config
```

### Upgrading from 0.1

- **Publish and run the new migration** with the `vendor:publish --tag=identity-migrations` and `migrate` commands
  above. It adds `oidc_session_id` and `oidc_auth_time` to Passport's refresh token table; without it, the token endpoint fails.
- Tokens issued before the upgrade have no linked session. Their refreshed ID tokens leave out `sid` and
  `auth_time` until the user signs in again.
- `IdTokenContext::$authTime` can be `null` when the original authentication time is unknown. Update
  `IdTokenIssued` listeners to handle that value before using the timestamp.
- If you bind a custom `SessionIdResolver`, update `recover()` to take the `sid` instead of the user and client.
  Implement `findActiveSessionUserId(string $sid, Client $client): int|string|null` for logout without a web session.
  Return the owner ID for an active session of that client, or `null` if it is missing, revoked, or belongs to another client.
- **`getAuthTime()` on the user model is no longer used; remove it.** The authentication time now comes from the session
  guard's `Login` event. Custom sign-in flows, such as SSO into the identity provider or magic links, must sign the user in
  through `Auth::guard(config('passport.guard'))->login($user)`. Otherwise clients with `max_age` keep sending the user
  back to the login page.
- Users who were signed in before the upgrade have no recorded authentication time. Clients with `max_age` or
  `default_max_age` ask them to sign in once more, and `prompt=none` requests receive `login_required` until they do.
- **Use a cache that all your servers share.** The nonce, `auth_time` and `sid` are kept in the default cache store until the
  authorization code is exchanged. If they are missing, `openid` code exchanges now fail with a logged `server_error`
  instead of returning an incomplete ID token. Clearing the cache during a deploy therefore interrupts sign-ins in progress.
- If you replaced Passport's `ApproveAuthorizationController`, extend
  `Mindtwo\LaravelIdentity\Http\Controllers\ApproveAuthorizationController` instead. Otherwise `openid` sign-ins that go
  through the consent screen fail.
- **`oidc_sessions` now uses Passport's database connection** (`passport.connection`). If you set
  `PASSPORT_CONNECTION` to a different connection than your default, move the `oidc_sessions` table to that connection.
  An empty table with the same schema also works: sessions started before the upgrade then miss front-channel and
  hint-based logout.
- If you bind a custom `AccessTokenRepository`, extend `Mindtwo\LaravelIdentity\Bridge\AccessTokenRepository`. With Passport's
  own class, a missing context is only detected after the tokens have been saved, and the opt-in logout revocation
  misses its access tokens. If you extend the package's `AccessTokenRepository` or `SidManager` and override the
  constructor, pass the new `Mindtwo\LaravelIdentity\Oidc\UserProvider` argument to the parent constructor.
- **Browser logout now asks for confirmation.** Signed-in visits to `GET /oauth/logout`, including links without RP
  parameters and first-party requests with only `client_id`, show `identity::logout-confirm`. Only a first-party
  `id_token_hint` for the user's active session in this browser skips it (see [RP-Initiated Logout](#rp-initiated-logout)).

### User providers

The issuer uses the user provider of the browser guard configured in `passport.guard`.
Configure the `api` guard to use that same provider; otherwise UserInfo is unavailable and clients without a provider
are rejected.

If another Passport guard uses a different user provider, set each OIDC client's Passport `provider` to the issuer's
provider; clients without a provider are rejected in that setup. UserInfo then requires a bearer token, RP logout
hints must reference an active OIDC session, and introspection omits `sub` and `username` for tokens that were not
issued through an OIDC grant. Providers that only back session guards, such as a separate admin panel, do not count.

On upgrade, publish and run the migration that adds `oidc_provider` to access tokens,
refresh tokens, and OIDC sessions. Existing records without a provider still work while
every Passport guard uses the issuer's provider. Otherwise, users with older
grants need to sign in again to get a new grant and OIDC session. Custom session ID
resolvers must scope session lookup and revocation to the issuer's provider.

## Quick start

### 1. Add OIDC metadata to your Client model

Extend Passport's client and apply the `HasOidcMetadata` trait, then register it with Passport:

```php
use Mindtwo\LaravelIdentity\Concerns\HasOidcMetadata;
use Laravel\Passport\Client as PassportClient;

class Client extends PassportClient
{
    use HasOidcMetadata;
}
```

```php
// AppServiceProvider::boot()
use Laravel\Passport\Passport;

Passport::useClientModel(\App\Models\Client::class);
```

The trait reads OIDC settings from these (nullable) columns, added by the migration:

| Column | Purpose |
| --- | --- |
| `subject_type` | `public` (default) or `pairwise` — selects the `sub` resolver |
| `sector_identifier_uri` | Host used to compute pairwise `sub` (falls back to redirect host) |
| `id_token_signed_response_alg` | Per-client signing algorithm (e.g. `RS512`) |
| `id_token_lifetime` | Per-client ID token lifetime in seconds |
| `default_max_age` | Forces re-authentication when the session is older, even if the request omits `max_age` |
| `first_party` | First-party clients skip the consent screen |
| `frontchannel_logout_uri` | RP endpoint loaded in an iframe on logout |
| `frontchannel_logout_session_required` | Append `iss`/`sid` to the front-channel logout URI |
| `post_logout_redirect_uris` | JSON array of allowed `post_logout_redirect_uri` values |

### 2. Expose claims from your User model

Your authenticatable must implement Passport's `OAuthenticatable`. To emit standard OIDC claims, 
register one or more `ClaimProvider`s and tag them `identity.claims`:

```php
use Mindtwo\LaravelIdentity\Contracts\ClaimProvider;
use Laravel\Passport\Contracts\OAuthenticatable;

class UserClaimProvider implements ClaimProvider
{
    public function getClaims(OAuthenticatable $user, array $scopes): array
    {
        return array_filter([
            'name' => $user->name,
            'email' => $user->email,
            'email_verified' => $user->hasVerifiedEmail(),
        ]);
    }

    /** Scopes this provider answers to. Return [] to always run. */
    public function handles(): array
    {
        return ['profile', 'email'];
    }
}
```

```php
// AppServiceProvider::register()
$this->app->tag(UserClaimProvider::class, 'identity.claims');
```

Claims are filtered against the granted scopes (`profile`, `email`, `address`, `phone`, …) before they reach 
the ID token and UserInfo response, so a provider can safely return everything it knows.

### 3. Authentication time and `max_age`

The package records when the configured `passport.guard` completes a login through Laravel's session guard.
Each browser session has its own authentication time. Apps with custom sign-in flows should call the session guard's
`login()` after they verify the user's credentials.

An expired browser session or a session restored from a remember-me cookie has an unknown authentication time.
If the request includes `max_age` or the client sets `default_max_age`, an unknown or stale time requires a fresh
login. A silent request (`prompt=none`) receives `login_required`. When no freshness check applies, an ID token
can omit an unknown `auth_time`.

#### Legacy authentication times

Previous versions sometimes stored the time of the authorization request in `oidc_auth_time`. The
`clear_legacy_oidc_auth_times` migration clears these values, so refreshed ID tokens omit `auth_time` until the user
next signs in. Publish and run it with the other migrations. Authorization codes and pending consent issued during the
deployment must be requested again.

Custom `SessionIdResolver` implementations must accept a nullable authentication time in
`forCurrentRequest()` and may return a null `auth_time` from `recover()`. Treat
`AuthorizationRequestValidated::$context->authTime` as nullable in listeners.

## Endpoints

All endpoints are registered automatically:

| Endpoint | Route name | Description |
| --- | --- | --- |
| `GET /.well-known/openid-configuration` | `identity.discovery` | Discovery document (cached) |
| `GET /.well-known/jwks.json` | `identity.jwks` | Public signing keys (JWKS, ETag-cached) |
| `GET\|POST /oauth/userinfo` | `identity.userinfo` | UserInfo (requires `openid` scope) |
| `POST /oauth/introspect` | `identity.introspect` | RFC 7662 introspection (client-authenticated) |
| `GET\|POST /oauth/logout` | `identity.end_session` | RP-Initiated Logout |
| `GET /oauth/logout/frontchannel` | `identity.frontchannel_logout` | Front-channel logout iframe page |

The ID token is added to the standard Passport token response (`/oauth/token`) whenever the `openid` scope is granted.

## Logout

### RP-Initiated Logout

Send the user to `identity.end_session` with an `id_token_hint` (or `client_id`), optional 
`post_logout_redirect_uri` (must be registered on the client) and `state`. The subject in `id_token_hint` is 
matched against the current user through the same subject resolver used at issuance, so pairwise subjects work correctly.
If you send both `id_token_hint` and `client_id`, the ID token's audience must include that client.

A signed-in browser visiting `GET /oauth/logout` sees a confirmation screen, unless a
[first-party client](#first-party-clients) sends an `id_token_hint` for the user's active session in this browser.
With a custom `SessionIdResolver`, RP logouts always show the confirmation screen. Visiting the page leaves the
session active. The confirmation form submits a CSRF-protected POST to `identity.end_session.confirm`.

The package provides a default confirmation page for both local and RP-initiated logout. Local logout always renders
`identity::logout-confirm`; publish it with `php artisan vendor:publish --tag=identity-views` to restyle it. To customize
the RP-initiated confirmation page, register a view:

```php
// AppServiceProvider::boot()
Identity::endSessionView('auth.logout-confirm');
// receives ['client' => Client, 'request' => LogoutRequest, 'state' => ?string]
```

A valid first-party `id_token_hint` can trigger logout after the Laravel web session expires if its `sid` still
identifies an active OIDC session for that client. Without a web session, other valid requests redirect to the
registered post-logout URI if supplied, or to the application home page.

When logout runs, the package revokes the user's OIDC sessions and invalidates the Laravel session attached to
the request. Other Laravel browser sessions can remain signed in. To revoke Passport access and refresh tokens
before the redirect, [enable the optional revocation listener](#revoke-oidc-tokens-on-logout).

Instead of a view name you can pass a closure. It receives the same data and may return a view name, a 
response, or any `Responsable` — so the screen can be an Inertia page, just like `Passport::authorizationView()`:

```php
Identity::endSessionView(fn (array $data) => Inertia::render('Auth/LogoutConfirm', [
    'clientName' => $data['client']->name,
    'clientId' => (string) $data['client']->getKey(),
    'idTokenHint' => request('id_token_hint'),
    'postLogoutRedirectUri' => $data['request']->postLogoutRedirectUri,
    'state' => $data['state'],
]));
```

Submit a custom confirmation form as a **native POST form** to `route('identity.end_session.confirm')`, including
the CSRF token and the logout parameters. A native form lets the browser follow the external RP redirect or
display the front-channel logout page.

### Front-Channel Logout

On logout the package renders a page with a hidden iframe per active session whose client registered 
a `frontchannel_logout_uri`. Sessions are tracked in `oidc_sessions`, and each iframe carries the same `sid` 
embedded in that session's ID token.

To brand the page, point `Identity::frontChannelLogoutLayout` at your own view and 
**embed the supplied Blade component** — you get the iframe-loading and redirect logic for free, you 
only style around it:

```blade
{{-- resources/views/layouts/logout.blade.php --}}
<x-app-layout>
    <p>Signing you out…</p>
    <x-identity::front-channel-logout :urls="$iframeUrls" :redirect="$redirectUri ?? '/'" />
</x-app-layout>
```

```php
Identity::frontChannelLogoutLayout('layouts.logout');
// your view receives ['iframeUrls' => array, 'redirectUri' => ?string]
```

`frontChannelLogoutLayout()` accepts the same closure form as `endSessionView()`. If you return an Inertia 
page from it, the Blade component is not available, so your page has to load the hidden `iframeUrls` iframes and 
redirect to `redirectUri` itself.

The `<x-identity::front-channel-logout>` component renders the hidden iframes and the JS that redirects once 
they have loaded (or after a timeout). If you don't register a layout, the package renders a minimal 
default page built from the same component.

## Configuration

`config/identity.php`:

| Key | Default | Description |
| --- | --- | --- |
| `issuer` | `config('app.url')` | OP issuer identifier (`IDENTITY_ISSUER`) |
| `id_token_lifetime` | `3600` | Default ID token lifetime (seconds) |
| `discovery_cache_ttl` | `3600` | Discovery document cache TTL; `0` disables |
| `pairwise_salt` | `null` | Secret for pairwise `sub` (`IDENTITY_PAIRWISE_SALT`); required for `pairwise` clients |
| `allow_cross_client_introspection` | `false` | Allow a client to introspect tokens it did not own |
| `introspection_rate_limit` | `600` | Introspection requests per minute per source IP (`IDENTITY_INTROSPECTION_RATE_LIMIT`) |
| `register_openid_scope` | `true` | Auto-register OIDC scopes via `Passport::tokensCan()` |
| `keys` | `[]` | Dedicated signing keys (see [Signing keys](#signing-keys-and-rotation)) |

### Introspection rate limit

`POST /oauth/introspect` applies a per-IP limit before checking client credentials. Every request counts.
When the limit is reached, the endpoint responds with `429 Too Many Requests` and a `Retry-After` header.

Set `IDENTITY_INTROSPECTION_RATE_LIMIT` to a positive integer based on the peak traffic you expect from
resource servers sharing one source IP. Behind a load balancer, configure
[Laravel's trusted proxies](https://laravel.com/docs/13.x/requests#configuring-trusted-proxies) so the app
can identify caller IPs. For multiple issuer instances, use a shared Laravel rate-limiter cache store so
they enforce the same counters.

### Discovery URLs behind a proxy

Set `IDENTITY_ISSUER` to the canonical public issuer URL. The default discovery builder uses
its scheme, host, and port for endpoint URLs and takes the paths from the named Laravel routes.
If you serve endpoints on a separate origin, rewrite their public paths, or serve the app from a subdirectory, bind a
custom `DiscoveryDocumentBuilder`. Discovery is cached separately for each configured issuer.

Configure your web server or [Laravel's trusted hosts middleware](https://laravel.com/docs/13.x/requests#configuring-trusted-hosts)
to accept only the public hostnames you serve. If a reverse proxy terminates TLS, configure
[trusted proxies](https://laravel.com/docs/13.x/requests#configuring-trusted-proxies) for the actual proxy and the
forwarded headers it sets. Use distinct Laravel cache prefixes for deployments with independent configuration
that share a cache backend.

### Static configuration (`Identity`)

Set in `AppServiceProvider::boot()`:

```php
use Mindtwo\LaravelIdentity\Identity;
use Mindtwo\LaravelIdentity\Jwt\Algorithm;

Identity::signingAlgorithm(Algorithm::ES256);                  // global default alg
Identity::endSessionView('auth.logout-confirm');               // RP logout screen
Identity::frontChannelLogoutLayout('layouts.logout');          // optional layout
Identity::firstPartyClientResolver(fn ($client) => $client->trusted);
```

## Subject types

`sub` resolution is dispatched per client by `ClientAwareSubjectResolver`:

- **public** (default) — `sub` is the user's identifier.
- **pairwise** — `sub` is a salted hash unique per sector, computed by `PairwiseSubjectResolver` from 
`sector_identifier_uri` (or the redirect host) plus `pairwise_salt`. Set `identity.pairwise_salt` when any client uses it.

Set a client's `subject_type` column to `pairwise` to opt in.

## Signing keys and rotation

By default, the **Passport RSA key** signs ID tokens and backs every `RS*` algorithm (`RS256`/`RS384`/`RS512`), 
selectable globally or per client.

For EC algorithms or key rotation, list dedicated keys in `identity.keys` (current/signing key first). When 
non-empty, `ConfigKeyResolver` is used automatically and every listed key is published in the JWKS so previously 
issued tokens keep verifying:

```php
'keys' => [
    ['private' => file_get_contents(storage_path('oidc/current.key')),
     'public'  => file_get_contents(storage_path('oidc/current.pub')),
     'algorithm' => 'ES256'],
    ['private' => file_get_contents(storage_path('oidc/previous.key')),
     'public'  => file_get_contents(storage_path('oidc/previous.pub')),
     'algorithm' => 'RS256'], // retiring key, still published
],
```

## First-party clients

A client is treated as first-party and skips the authorization consent screen when either:

- a resolver registered via `Identity::firstPartyClientResolver()` returns `true`, or
- the client model uses `HasOidcMetadata` and its `first_party` column is `true`.

## Events

Listen via Laravel's event system:

| Event | Dispatched when |
| --- | --- |
| `AuthorizationRequestValidated` | An OIDC authorization request passes validation (carries the `AuthRequestContext`) |
| `IdTokenIssued` | An ID token is minted (carries the `IdTokenContext` and the encoded token) |
| `UserLoggedOut` | A user logs out (carries the initiating client, or `null` for local logout) |

For logout side effects that **must complete before the redirect** (e.g. revoking tokens), implement 
`LogoutEventListener` and tag it `identity.logout_listeners` — these run synchronously, ahead of the dispatched event:

```php
$this->app->tag(RevokeTokensOnLogout::class, 'identity.logout_listeners');
```

### Revoke OIDC tokens on logout

To opt in, register the package's synchronous listener in your application's service provider:

```php
use Mindtwo\LaravelIdentity\Logout\RevokeOidcTokensOnLogout;

// AppServiceProvider::register()
$this->app->tag(RevokeOidcTokensOnLogout::class, 'identity.logout_listeners');
```

The listener revokes Passport access and refresh tokens it can associate with the user's OIDC grants for this
issuer. It uses the provider recorded on access tokens and the session links recorded on refresh tokens. A
linked refresh token can be revoked even after Passport has purged its original access-token row.
The listener revokes tokens recorded at logout. Token exchanges already in flight can finish concurrently.

Use your own synchronous listener if your app needs to revoke unrelated OAuth or personal access tokens, or
if it can identify older grants or custom sessions whose ownership the package cannot determine.

## Extension points

Every collaborator is bound to a contract and can be swapped in the container. Respecting custom Passport 
models, all client/user lookups go through `Passport::clientModel()` and the configured auth provider.

| Contract | Default | Responsibility |
| --- | --- | --- |
| `KeyResolver` | `PassportKeyResolver` / `ConfigKeyResolver` | Signing key material + JWKS |
| `SubjectIdentifierResolver` | `ClientAwareSubjectResolver` | The `sub` claim |
| `ScopeRegistrar` | `StandardScopeRegistrar` | Scope → claim mapping |
| `SessionIdResolver` | `SidManager` | `sid` issuance, recovery, owner lookup, and revocation |
| `DiscoveryDocumentBuilder` | `DefaultDiscoveryBuilder` | The discovery document |

To add a custom scope and the claims it grants, call `Identity::registerScope()` from
any service provider's `register()` or `boot()` — order relative to this package does
not matter, and the scope reaches Passport, discovery, and claim filtering automatically:

```php
use Mindtwo\LaravelIdentity\Identity;

// AppServiceProvider::boot()
Identity::registerScope('org', [
    'https://issuer.example/department',
    'https://issuer.example/team',
]);
```

The claim names must match the keys your `ClaimProvider` emits; namespace any
non-standard claims with a URI you own so they cannot collide with standard ones.

To replace a collaborator entirely, swap its container binding:

```php
$this->app->extend(ScopeRegistrar::class, function ($registrar) {
    // return your own ScopeRegistrar implementation
    return $registrar;
});
```

## Token introspection

`POST /oauth/introspect` implements RFC 7662. Clients authenticate via `client_secret_basic` or 
`client_secret_post`. By default a client may only introspect its own tokens; set `allow_cross_client_introspection` 
to `true` to lift that restriction. Revoked or expired tokens return `{"active": false}`.

## Testing

```bash
composer test       # or: vendor/bin/phpunit
```

## License

MIT
