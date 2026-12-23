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
        ?DateTimeImmutable $authTime,
        ?string $sid = null,
        ?string $provider = null,
    ): void {
        $this->cache->put(self::PREFIX.$authCodeId, [
            'nonce' => $nonce,
            'authenticated_at' => $authTime?->getTimestamp(),
            'sid' => $sid,
            'provider' => $provider,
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

        if (! is_array($context) || ! array_key_exists('authenticated_at', $context)
            || ($context['authenticated_at'] !== null && ! is_int($context['authenticated_at']))) {
            $exception = OAuthServerException::serverError('OIDC authorization context unavailable');
            // Passport wraps this in an HttpResponseException, which Laravel never logs.
            report($exception);

            throw $exception;
        }

        request()->attributes->set('identity.token_auth_context', $context);
    }

    public function completeAuthCodeExchange(string $authCodeId): void
    {
        // Without a captured context, the id_token response still needs the auth code id to load it.
        if ($this->currentAuthCodeContext() === null || $this->currentAuthCodeId() !== $authCodeId) {
            return;
        }

        $this->cache->forget(self::PREFIX.$authCodeId);
        request()->attributes->remove('identity.auth_code_id');
    }

    /**
     * @return array{nonce: ?string, authenticated_at: ?int, sid: ?string, provider?: ?string}|null
     */
    public function currentAuthCodeContext(): ?array
    {
        return request()->attributes->get('identity.token_auth_context');
    }

    public function currentGrantProvider(): ?string
    {
        return $this->currentAuthCodeContext()['provider']
            ?? request()->attributes->get('identity.refresh_provider');
    }
}
