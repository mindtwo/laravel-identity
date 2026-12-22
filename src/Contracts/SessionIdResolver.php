<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Contracts;

use DateTimeImmutable;
use Laravel\Passport\Client;
use Laravel\Passport\Contracts\OAuthenticatable;

interface SessionIdResolver
{
    /**
     * Return (or create) the stable `sid` for the current request context,
     * recording the authentication time so it can be replayed on refresh.
     */
    public function forCurrentRequest(OAuthenticatable $user, Client $client, DateTimeImmutable $authTime): string;

    /**
     * Recover the original `auth_time` of an active session — used when reissuing
     * an id_token on the refresh_token grant, where no web session or authorization
     * code is available. Marks the session as seen, since a refresh is activity.
     *
     * @return array{sid: string, auth_time: int}|null
     */
    public function recover(string $sid): ?array;

    /**
     * Resolve the owner of an active session for the given client during logout.
     * Return null for an unknown or revoked session or a different client.
     */
    public function findActiveSessionUserId(string $sid, Client $client): int|string|null;

    /**
     * Revoke all active session ids for the given user (called on logout).
     */
    public function invalidate(OAuthenticatable $user): void;
}
