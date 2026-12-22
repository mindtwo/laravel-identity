<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Bridge;

use Laravel\Passport\Bridge\RefreshTokenRepository as PassportRefreshTokenRepository;
use Laravel\Passport\Passport;
use Laravel\Passport\RefreshToken;
use League\OAuth2\Server\Entities\RefreshTokenEntityInterface;

class RefreshTokenRepository extends PassportRefreshTokenRepository
{
    private ?RefreshToken $previousToken = null;

    public function isRefreshTokenRevoked(string $tokenId): bool
    {
        // League checks the original grant before it persists the replacement token.
        $this->previousToken = Passport::refreshToken()->newQuery()
            ->useWritePdo()
            ->whereKey($tokenId)
            ->where('revoked', false)
            ->first(['oidc_session_id', 'oidc_auth_time']);

        return ! $this->previousToken instanceof RefreshToken;
    }

    public function persistNewRefreshToken(RefreshTokenEntityInterface $refreshTokenEntity): void
    {
        $previousToken = $this->previousToken;
        $this->previousToken = null;

        parent::persistNewRefreshToken($refreshTokenEntity);

        $sessionId = $previousToken?->getAttribute('oidc_session_id');

        if ($sessionId !== null) {
            Passport::refreshToken()->newQuery()
                ->whereKey($refreshTokenEntity->getIdentifier())
                ->update([
                    'oidc_session_id' => $sessionId,
                    'oidc_auth_time' => $previousToken?->getAttribute('oidc_auth_time'),
                ]);
        }
    }
}
