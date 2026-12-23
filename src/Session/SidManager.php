<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Session;

use DateTimeImmutable;
use Illuminate\Http\Request;
use Laravel\Passport\Client;
use Laravel\Passport\Contracts\OAuthenticatable;
use Mindtwo\LaravelIdentity\Contracts\SessionIdResolver;
use Mindtwo\LaravelIdentity\Oidc\UserProvider;

class SidManager implements SessionIdResolver
{
    public function __construct(
        private readonly Request $request,
        private readonly UserProvider $userProvider,
    ) {}

    public function forCurrentRequest(OAuthenticatable $user, Client $client, ?DateTimeImmutable $authTime): string
    {
        $sessionId = $this->request->hasSession() ? $this->request->session()->getId() : '';
        $userId = $user->getAuthIdentifier();
        $clientId = (string) $client->getKey();

        $sessions = OidcSession::query();
        $this->userProvider->constrainRecords($sessions);
        $session = $sessions->firstOrCreate(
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
                'oidc_provider' => $this->userProvider->name(),
            ],
        );

        if ($session->wasRecentlyCreated === false) {
            $session->auth_time = $authTime;
            $session->last_seen_at = now();
            $session->oidc_provider = $this->userProvider->name();
            $session->saveQuietly();
        }

        return $session->id;
    }

    public function recover(string $sid): ?array
    {
        $sessions = OidcSession::query()
            ->whereKey($sid)
            ->whereNull('revoked_at');
        $this->userProvider->constrainRecords($sessions);
        $session = $sessions->first();

        if ($session === null) {
            return null;
        }

        // A refresh is activity: without this, a session kept alive only by refresh tokens
        // would look idle from its last authorization on.
        $session->last_seen_at = now();
        $session->saveQuietly();

        return [
            'sid' => $session->id,
            'auth_time' => $session->auth_time?->getTimestamp(),
        ];
    }

    public function findActiveSessionUserId(string $sid, Client $client): int|string|null
    {
        if (! $this->userProvider->acceptsClient($client)) {
            return null;
        }

        $sessions = OidcSession::query()
            ->whereKey($sid)
            ->where('client_id', (string) $client->getKey())
            ->whereNull('revoked_at');
        $this->userProvider->constrainRecords($sessions);

        return $sessions->value('user_id');
    }

    public function invalidate(OAuthenticatable $user): void
    {
        if (! $this->userProvider->acceptsUser($user)) {
            return;
        }

        $sessions = OidcSession::where('user_id', $user->getAuthIdentifier())->whereNull('revoked_at');
        $this->userProvider->constrainRecords($sessions);
        $sessions->update(['revoked_at' => now()]);
    }
}
