<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Session;

use DateTimeImmutable;
use Illuminate\Http\Request;
use Laravel\Passport\Client;
use Laravel\Passport\Contracts\OAuthenticatable;
use Mindtwo\LaravelIdentity\Contracts\SessionIdResolver;

class SidManager implements SessionIdResolver
{
    public function __construct(
        private readonly Request $request,
    ) {}

    public function forCurrentRequest(OAuthenticatable $user, Client $client, DateTimeImmutable $authTime): string
    {
        $sessionId = $this->request->hasSession() ? $this->request->session()->getId() : '';
        $userId = $user->getAuthIdentifier();
        $clientId = (string) $client->getKey();

        $session = OidcSession::firstOrCreate(
            [
                'user_id' => $userId,
                'client_id' => $clientId,
                'laravel_session_id' => $sessionId,
                'revoked_at' => null,
            ],
            [
                'auth_time' => $authTime,
                'created_at' => now(),
                'last_seen_at' => now(),
            ],
        );

        if ($session->wasRecentlyCreated === false) {
            $session->last_seen_at = now();
            $session->saveQuietly();
        }

        return $session->id;
    }

    public function recover(string $sid): ?array
    {
        $session = OidcSession::query()
            ->whereKey($sid)
            ->whereNull('revoked_at')
            ->first();

        if ($session === null) {
            return null;
        }

        // A refresh is activity: without this, a session kept alive only by refresh tokens
        // would look idle from its last authorization on.
        $session->last_seen_at = now();
        $session->saveQuietly();

        return [
            'sid' => $session->id,
            'auth_time' => ($session->auth_time ?? $session->created_at)->getTimestamp(),
        ];
    }

    public function findActiveSessionUserId(string $sid, Client $client): int|string|null
    {
        return OidcSession::query()
            ->whereKey($sid)
            ->where('client_id', (string) $client->getKey())
            ->whereNull('revoked_at')
            ->value('user_id');
    }

    public function invalidate(OAuthenticatable $user): void
    {
        OidcSession::where('user_id', $user->getAuthIdentifier())
            ->whereNull('revoked_at')
            ->update(['revoked_at' => now()]);
    }
}
