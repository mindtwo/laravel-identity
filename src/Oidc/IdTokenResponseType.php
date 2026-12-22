<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Oidc;

use DateTimeImmutable;
use Illuminate\Contracts\Events\Dispatcher;
use Laravel\Passport\Contracts\OAuthenticatable;
use Laravel\Passport\Passport;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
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
        $scopes = array_map(fn ($scope) => $scope->getIdentifier(), $accessToken->getScopes());

        if (! in_array('openid', $scopes, strict: true)) {
            return [];
        }

        $userIdentifier = $accessToken->getUserIdentifier();

        if ($userIdentifier === null) {
            return [];
        }

        /** @var OAuthenticatable|null $user */
        $user = $this->userProvider->findById($userIdentifier);

        if ($user === null) {
            return [];
        }

        $clientId = $accessToken->getClient()->getIdentifier();
        $client = Passport::clientModel()::query()->find($clientId);

        if ($client === null) {
            return [];
        }

        $authCodeId = $this->nonceStore->currentAuthCodeId();
        $nonceData = $authCodeId !== null ? $this->nonceStore->pull($authCodeId) : null;

        if ($nonceData !== null) {
            // Authorization code grant: nonce, sid and auth_time were bound to the code.
            $nonce = $nonceData['nonce'] ?? null;
            $sid = $nonceData['sid'] ?? null;
            $authTimestamp = $nonceData['auth_time'] ?? time();

            if ($sid !== null && isset($this->refreshToken)) {
                Passport::refreshToken()->newQuery()
                    ->whereKey($this->refreshToken->getIdentifier())
                    ->update(['oidc_session_id' => $sid, 'oidc_auth_time' => $authTimestamp]);
            }
        } else {
            $refreshToken = isset($this->refreshToken)
                ? Passport::refreshToken()->newQuery()
                    ->useWritePdo()
                    ->find($this->refreshToken->getIdentifier(), ['oidc_session_id', 'oidc_auth_time'])
                : null;
            $sessionId = $refreshToken?->getAttribute('oidc_session_id');
            $recovered = $sessionId !== null ? $this->sidResolver->recover($sessionId) : null;
            $originalAuthTime = $refreshToken?->getAttribute('oidc_auth_time');
            $nonce = null;
            $sid = $recovered['sid'] ?? null;
            $authTimestamp = $sid !== null && $originalAuthTime !== null ? (int) $originalAuthTime : null;
        }

        $authTime = $authTimestamp !== null
            ? new DateTimeImmutable()->setTimestamp($authTimestamp)
            : null;

        $now = new DateTimeImmutable;
        $lifetime = method_exists($client, 'getIdTokenLifetimeInSeconds')
            ? $client->getIdTokenLifetimeInSeconds()
            : (int) config('identity.id_token_lifetime', 3600);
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
}
