<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Introspection;

use InvalidArgumentException;
use Laravel\Passport\Client;
use Laravel\Passport\Contracts\OAuthenticatable;
use Laravel\Passport\Passport;
use Laravel\Passport\Token;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\ResourceServer;
use Mindtwo\LaravelIdentity\Contracts\SubjectIdentifierResolver;
use Mindtwo\LaravelIdentity\Identity;
use Mindtwo\LaravelIdentity\Oidc\UserProvider;
use Nyholm\Psr7\ServerRequest;

readonly class TokenIntrospector
{
    public function __construct(
        private UserProvider $userProvider,
        private SubjectIdentifierResolver $subjectResolver,
        private ResourceServer $resourceServer,
    ) {}

    /**
     * Introspect a token, returning an RFC 7662 response payload.
     *
     * Only access tokens are introspectable: Passport refresh tokens are opaque
     * encrypted blobs, so the optional `token_type_hint` carries no optimization
     * value here and is intentionally not part of this signature (RFC 7662 §2.1).
     *
     * @see https://datatracker.ietf.org/doc/html/rfc7662#section-2.2
     *
     * @return array<string, mixed>
     */
    public function introspect(string $token, Client $requestingClient): array
    {
        $record = $this->findToken($token);

        if (! $record instanceof Token) {
            return ['active' => false];
        }

        if (! $this->clientMayIntrospect($record, $requestingClient)) {
            return ['active' => false];
        }

        return $this->buildActivePayload($record);
    }

    private function findToken(string $token): ?Token
    {
        $id = $this->verifiedAccessTokenId($token);

        if ($id === null) {
            return null;
        }

        /** @var Token|null $record */
        $record = Passport::tokenModel()::query()->find($id);

        if ($record === null || $record->revoked) {
            return null;
        }

        if ($record->expires_at !== null && $record->expires_at->isPast()) {
            return null;
        }

        return $record;
    }

    private function verifiedAccessTokenId(string $token): ?string
    {
        try {
            $request = new ServerRequest('POST', '', ['Authorization' => 'Bearer '.$token]);
        } catch (InvalidArgumentException) {
            return null;
        }

        try {
            $verified = $this->resourceServer->validateAuthenticatedRequest($request);
        } catch (OAuthServerException) {
            return null;
        }

        $id = $verified->getAttribute('oauth_access_token_id');

        return is_string($id) ? $id : null;
    }

    private function clientMayIntrospect(Token $token, Client $requestingClient): bool
    {
        if (config('identity.allow_cross_client_introspection', false)) {
            return true;
        }

        return $token->client_id === (string) $requestingClient->getKey();
    }

    /**
     * @return array<string, mixed>
     */
    private function buildActivePayload(Token $token): array
    {
        $issuer = Identity::issuer();

        $payload = [
            'active' => true,
            'scope' => $token->scopes ? implode(' ', $token->scopes) : '',
            'client_id' => $token->client_id,
            'token_type' => 'Bearer',
            'exp' => $token->expires_at?->getTimestamp(),
            'iat' => $token->created_at?->getTimestamp(),
            'iss' => $issuer,
            'jti' => $token->id,
            'aud' => $token->client_id,
        ];

        if ($token->user_id !== null && $this->userProvider->acceptsProvider($token->getAttribute('oidc_provider'))) {
            /** @var Client|null $client */
            $client = Passport::clientModel()::query()->find($token->client_id);
            $user = $client !== null && $this->userProvider->acceptsClient($client)
                ? $this->userProvider->findById($token->user_id)
                : null;

            if ($user instanceof OAuthenticatable) {
                $payload['sub'] = $this->subjectResolver->resolve($user, $client);

                if (method_exists($user, 'getEmailForPasswordReset')) {
                    $payload['username'] = $user->getEmailForPasswordReset();
                }
            }
        }

        return array_filter($payload, fn ($v): bool => $v !== null);
    }
}
