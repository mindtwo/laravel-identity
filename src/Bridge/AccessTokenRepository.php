<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Bridge;

use Illuminate\Contracts\Events\Dispatcher;
use Laravel\Passport\Bridge\AccessTokenRepository as PassportAccessTokenRepository;
use Laravel\Passport\Passport;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use Mindtwo\LaravelIdentity\Oidc\NonceStore;
use Mindtwo\LaravelIdentity\Oidc\UserProvider;

class AccessTokenRepository extends PassportAccessTokenRepository
{
    public function __construct(
        Dispatcher $events,
        private readonly NonceStore $nonceStore,
        private readonly UserProvider $userProvider,
    ) {
        parent::__construct($events);
    }

    public function persistNewAccessToken(AccessTokenEntityInterface $accessTokenEntity): void
    {
        $openid = array_any(
            $accessTokenEntity->getScopes(),
            fn (ScopeEntityInterface $scope): bool => $scope->getIdentifier() === 'openid',
        );

        if ($openid) {
            // League has finished validating the exchange, including PKCE, before writing tokens here.
            $this->nonceStore->captureAuthCodeContext();

            if ($accessTokenEntity->getUserIdentifier() !== null
                && ! $this->userProvider->acceptsProvider($this->nonceStore->currentGrantProvider())) {
                throw OAuthServerException::invalidGrant('The grant is not associated with the issuer user provider.');
            }
        }

        parent::persistNewAccessToken($accessTokenEntity);

        // Downscoped refreshes of an OIDC grant drop `openid`, but keep the provider their grant was issued for.
        $provider = $openid
            ? $this->userProvider->name()
            : $this->nonceStore->currentGrantProvider();

        if ($accessTokenEntity->getUserIdentifier() !== null && $provider !== null) {
            Passport::token()->newQuery()
                ->whereKey($accessTokenEntity->getIdentifier())
                ->update(['oidc_provider' => $provider]);
        }
    }
}
