<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Discovery;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\URL;
use InvalidArgumentException;
use Mindtwo\LaravelIdentity\Contracts\DiscoveryDocumentBuilder;
use Mindtwo\LaravelIdentity\Contracts\KeyResolver;
use Mindtwo\LaravelIdentity\Contracts\ScopeRegistrar;
use Mindtwo\LaravelIdentity\Identity;

class DefaultDiscoveryBuilder implements DiscoveryDocumentBuilder
{
    public function __construct(
        private readonly KeyResolver $keyResolver,
        private readonly ScopeRegistrar $scopeRegistrar,
    ) {}

    public function build(): array
    {
        $issuer = Identity::issuer();
        $origin = $this->issuerOrigin($issuer);
        // A detached generator ignores forced root URLs and the request's base path, so paths come only from the routes.
        $urls = clone URL::getFacadeRoot();
        $urls->setRequest(Request::create($origin));
        $urls->useOrigin($origin);

        // Drop only absent (null) values — false booleans like
        // *_parameter_supported must remain in the document.
        return array_filter([
            'issuer' => $issuer,
            'authorization_endpoint' => $origin.$urls->route('passport.authorizations.authorize', absolute: false),
            'token_endpoint' => $origin.$urls->route('passport.token', absolute: false),
            'userinfo_endpoint' => $origin.$urls->route('identity.userinfo', absolute: false),
            'jwks_uri' => $origin.$urls->route('identity.jwks', absolute: false),
            'end_session_endpoint' => $origin.$urls->route('identity.end_session', absolute: false),
            'introspection_endpoint' => $origin.$urls->route('identity.introspect', absolute: false),
            'response_types_supported' => ['code'],
            'response_modes_supported' => ['query'],
            'grant_types_supported' => ['authorization_code', 'refresh_token'],
            'subject_types_supported' => ['public', 'pairwise'],
            'id_token_signing_alg_values_supported' => $this->keyResolver->supportedAlgs(),
            'scopes_supported' => $this->scopeRegistrar->all(),
            // Confidential clients authenticate with a secret; public (PKCE)
            // clients authenticate with `none` (RFC 8414 / Passport public clients).
            'token_endpoint_auth_methods_supported' => ['client_secret_basic', 'client_secret_post', 'none'],
            // Scope-mapped claims plus the always-emitted id_token claims that are
            // not tied to a scope (Discovery 1.0 §3; list is non-exhaustive).
            'claims_supported' => array_values(array_unique([
                'sub', 'iss', 'aud', 'exp', 'iat', 'auth_time',
                ...$this->scopeRegistrar->allClaims(),
            ])),
            'code_challenge_methods_supported' => ['S256'],
            'request_parameter_supported' => false,
            // Defaults to true per Discovery 1.0; advertised explicitly since this OP
            // does not accept the request_uri parameter.
            'request_uri_parameter_supported' => false,
            'claims_parameter_supported' => false,
            'frontchannel_logout_supported' => true,
            'frontchannel_logout_session_supported' => true,
        ], static fn (array|bool|string $value): bool => $value !== null);
    }

    private function issuerOrigin(string $issuer): string
    {
        $parts = parse_url($issuer);
        $scheme = mb_strtolower($parts['scheme'] ?? '');
        $host = $parts['host'] ?? null;

        if (! in_array($scheme, ['http', 'https'], strict: true) || $host === null) {
            throw new InvalidArgumentException('The OIDC issuer must be an absolute HTTP or HTTPS URL.');
        }

        return $scheme.'://'.$host.(isset($parts['port']) ? ':'.$parts['port'] : '');
    }
}
