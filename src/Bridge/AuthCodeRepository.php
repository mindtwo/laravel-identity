<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Bridge;

use DateTimeImmutable;
use Laravel\Passport\Bridge\AuthCodeRepository as PassportAuthCodeRepository;
use League\OAuth2\Server\Entities\AuthCodeEntityInterface;
use Mindtwo\LaravelIdentity\Oidc\NonceStore;

/**
 * Extends Passport's auth code repository to carry the OIDC nonce and auth_time
 * from the authorization request onto the issued auth code.
 */
class AuthCodeRepository extends PassportAuthCodeRepository
{
    public function __construct(
        private readonly NonceStore $nonceStore,
    ) {}

    public function persistNewAuthCode(AuthCodeEntityInterface $authCodeEntity): void
    {
        parent::persistNewAuthCode($authCodeEntity);

        $attributes = request()->attributes;
        $data = $attributes->get('identity.oidc_auth');
        $attributes->remove('identity.oidc_auth');

        if (is_array($data) && array_key_exists('authenticated_at', $data)) {
            $timestamp = $data['authenticated_at'];
            $this->nonceStore->bindToAuthCode(
                $authCodeEntity->getIdentifier(),
                $data['nonce'] ?? null,
                is_int($timestamp) ? new DateTimeImmutable()->setTimestamp($timestamp) : null,
                $data['sid'] ?? null,
                $data['provider'] ?? null,
            );
        }
    }

    public function revokeAuthCode(string $codeId): void
    {
        parent::revokeAuthCode($codeId);
        $this->nonceStore->completeAuthCodeExchange($codeId);
    }

    public function isAuthCodeRevoked(string $codeId): bool
    {
        $revoked = parent::isAuthCodeRevoked($codeId);

        if (! $revoked) {
            $this->nonceStore->rememberAuthCode($codeId);
        }

        return $revoked;
    }
}
