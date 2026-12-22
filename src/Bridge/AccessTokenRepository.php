<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Bridge;

use Illuminate\Contracts\Events\Dispatcher;
use Laravel\Passport\Bridge\AccessTokenRepository as PassportAccessTokenRepository;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use Mindtwo\LaravelIdentity\Oidc\NonceStore;

class AccessTokenRepository extends PassportAccessTokenRepository
{
    public function __construct(
        Dispatcher $events,
        private readonly NonceStore $nonceStore,
    ) {
        parent::__construct($events);
    }

    public function persistNewAccessToken(AccessTokenEntityInterface $accessTokenEntity): void
    {
        if (array_any(
            $accessTokenEntity->getScopes(),
            fn (ScopeEntityInterface $scope): bool => $scope->getIdentifier() === 'openid',
        )) {
            // League has finished validating the exchange, including PKCE, before writing tokens here.
            $this->nonceStore->captureAuthCodeContext();
        }

        parent::persistNewAccessToken($accessTokenEntity);
    }
}
