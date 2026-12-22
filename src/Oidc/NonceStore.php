<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Oidc;

use DateTimeImmutable;
use Illuminate\Contracts\Cache\Repository as Cache;
use League\OAuth2\Server\Exception\OAuthServerException;

class NonceStore
{
    private const string PREFIX = 'identity:nonce:';

    /** Default TTL: 10 minutes (auth code lifetime). */
    private const int TTL = 600;

    public function __construct(
        private readonly Cache $cache,
    ) {}

    /**
     * Associate the nonce, auth_time and session id with a freshly persisted auth code.
     */
    public function bindToAuthCode(
        string $authCodeId,
        ?string $nonce,
        DateTimeImmutable $authTime,
        ?string $sid = null,
    ): void {
        $this->cache->put(self::PREFIX.$authCodeId, [
            'nonce' => $nonce,
            'auth_time' => $authTime->getTimestamp(),
            'sid' => $sid,
        ], self::TTL);
    }

    public function rememberAuthCode(string $authCodeId): void
    {
        request()->attributes->set('identity.auth_code_id', $authCodeId);
    }

    public function currentAuthCodeId(): ?string
    {
        return request()->attributes->get('identity.auth_code_id');
    }

    public function captureAuthCodeContext(): void
    {
        $authCodeId = $this->currentAuthCodeId();

        if ($authCodeId === null) {
            return;
        }

        $context = $this->cache->get(self::PREFIX.$authCodeId);

        if (! is_array($context) || ! is_int($context['auth_time'] ?? null)) {
            throw OAuthServerException::serverError('OIDC authorization context unavailable');
        }

        request()->attributes->set('identity.token_auth_context', $context);
    }

    public function completeAuthCodeExchange(string $authCodeId): void
    {
        if ($this->currentAuthCodeContext() !== null && $this->currentAuthCodeId() === $authCodeId) {
            $this->cache->forget(self::PREFIX.$authCodeId);
        }

        request()->attributes->remove('identity.auth_code_id');
    }

    /**
     * @return array{nonce: ?string, auth_time: int, sid: ?string}|null
     */
    public function currentAuthCodeContext(): ?array
    {
        return request()->attributes->get('identity.token_auth_context');
    }
}
