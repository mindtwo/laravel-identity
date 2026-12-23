<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Oidc;

use DateTimeImmutable;
use Illuminate\Contracts\Events\Dispatcher;
use Laravel\Passport\Contracts\OAuthenticatable;
use Laravel\Passport\Passport;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\ResponseTypes\BearerTokenResponse;
use Mindtwo\LaravelIdentity\Contracts\SessionIdResolver;
use Mindtwo\LaravelIdentity\Contracts\SubjectIdentifierResolver;
use Mindtwo\LaravelIdentity\Events\IdTokenIssued;
use Mindtwo\LaravelIdentity\Identity;
use Mindtwo\LaravelIdentity\Jwt\JwtIssuer;

class IdTokenResponseType extends BearerTokenResponse
{
    public function __construct(
        private readonly JwtIssuer $jwtIssuer,
        private readonly ClaimAggregator $claimAggregator,
        private readonly SubjectIdentifierResolver $subjectResolver,
        private readonly NonceStore $nonceStore,
        private readonly UserProvider $userProvider,
        private readonly SessionIdResolver $sidResolver,
        private readonly Dispatcher $events,
    ) {}

    /**
     * @return array<string, string>
     */
    protected function getExtraParams(AccessTokenEntityInterface $accessToken): array
    {
        $scopes = array_map(
            fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(),
            $accessToken->getScopes(),
        );

        if (! in_array('openid', $scopes, strict: true)) {
            // A refresh with fewer scopes still counts as session activity.
            $this->recoverRefreshSession();

            return [];
        }

        $userIdentifier = $accessToken->getUserIdentifier();

        if ($userIdentifier === null) {
            return [];
        }

        $clientId = $accessToken->getClient()->getIdentifier();
        $client = Passport::clientModel()::query()->find($clientId);

        if ($this->nonceStore->currentAuthCodeContext() === null) {
            // Host apps may bind their own access token repository, which skips the earlier capture.
            $this->nonceStore->captureAuthCodeContext();
        }

        $nonceData = $this->nonceStore->currentAuthCodeContext();

        if ($client === null || ! $this->userProvider->acceptsClient($client)
            || ! $this->userProvider->acceptsProvider($this->nonceStore->currentGrantProvider())) {
            throw OAuthServerException::invalidGrant('The grant is not associated with the issuer user provider.');
        }

        $user = $this->userProvider->findById($userIdentifier);

        if (! $user instanceof OAuthenticatable) {
            return [];
        }

        $provider = $this->userProvider->name();
        Passport::token()->newQuery()
            ->whereKey($accessToken->getIdentifier())
            ->update(['oidc_provider' => $provider]);

        if ($nonceData !== null) {
            // Authorization code grant: nonce, sid and auth_time were bound to the code.
            $nonce = $nonceData['nonce'] ?? null;
            $sid = $nonceData['sid'] ?? null;
            $authTimestamp = $nonceData['authenticated_at'];

            if (isset($this->refreshToken)) {
                Passport::refreshToken()->newQuery()
                    ->whereKey($this->refreshToken->getIdentifier())
                    ->update([
                        'oidc_session_id' => $sid,
                        'oidc_auth_time' => $authTimestamp,
                        'oidc_provider' => $provider,
                    ]);
            }
        } else {
            $recovered = $this->recoverRefreshSession();
            $nonce = null;
            $sid = $recovered['sid'] ?? null;
            $authTimestamp = $recovered['auth_time'] ?? null;
        }

        $authTime = $authTimestamp !== null
            ? new DateTimeImmutable()->setTimestamp($authTimestamp)
            : null;

        $now = new DateTimeImmutable;
        $lifetime = method_exists($client, 'getIdTokenLifetimeInSeconds')
            ? $client->getIdTokenLifetimeInSeconds()
            : (int) config('identity.id_token_lifetime', 3_600);
        $expiresAt = $now->modify("+{$lifetime} seconds");

        $algorithm = method_exists($client, 'getIdTokenSigningAlgorithm')
            ? $client->getIdTokenSigningAlgorithm()
            : Identity::$defaultSigningAlgorithm;

        $subject = $this->subjectResolver->resolve($user, $client);

        $claims = $this->claimAggregator->aggregate($user, $scopes);

        $context = new IdTokenContext(
            user: $user,
            client: $client,
            scopes: $scopes,
            issuedAt: $now,
            expiresAt: $expiresAt,
            authTime: $authTime,
            claims: $claims,
            nonce: $nonce,
            sid: $sid,
            subject: $subject,
            algorithm: $algorithm,
        );

        $idToken = $this->jwtIssuer->issueIdToken($context);

        $this->events->dispatch(new IdTokenIssued($context, $idToken));

        return ['id_token' => $idToken];
    }

    /**
     * @return array{sid: string, auth_time: ?int}|null
     */
    private function recoverRefreshSession(): ?array
    {
        if (! isset($this->refreshToken)) {
            return null;
        }

        $refreshToken = Passport::refreshToken()->newQuery()
            ->useWritePdo()
            ->find($this->refreshToken->getIdentifier(), ['oidc_session_id', 'oidc_auth_time']);
        $sessionId = $refreshToken?->getAttribute('oidc_session_id');
        $recovered = $sessionId !== null ? $this->sidResolver->recover($sessionId) : null;

        if ($recovered === null) {
            return null;
        }

        $originalAuthTime = $refreshToken?->getAttribute('oidc_auth_time');

        return [
            'sid' => $recovered['sid'],
            'auth_time' => $originalAuthTime !== null ? (int) $originalAuthTime : null,
        ];
    }
}
