<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Bridge;

use Laravel\Passport\Bridge\AccessTokenRepository as PassportAccessTokenRepository;
use Laravel\Passport\Passport;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;

/**
 * Extends Passport's access token repository to hand the OIDC session of a
 * refreshed token on to its replacement. A user can have several sessions with
 * the same client (one per device), so the session can't be found by user and client.
 */
class AccessTokenRepository extends PassportAccessTokenRepository
{
    private ?string $refreshedSessionId = null;

    public function revokeAccessToken(string $tokenId): void
    {
        // On the refresh grant, League revokes the old token right before it issues the new one.
        $this->refreshedSessionId = Passport::token()->newQuery()->whereKey($tokenId)->value('oidc_session_id');

        parent::revokeAccessToken($tokenId);
    }

    public function persistNewAccessToken(AccessTokenEntityInterface $accessTokenEntity): void
    {
        $sessionId = $this->refreshedSessionId;
        $this->refreshedSessionId = null;

        parent::persistNewAccessToken($accessTokenEntity);

        if ($sessionId !== null) {
            Passport::token()->newQuery()
                ->whereKey($accessTokenEntity->getIdentifier())
                ->update(['oidc_session_id' => $sessionId]);
        }
    }
}
