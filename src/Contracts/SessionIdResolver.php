<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Contracts;

use DateTimeImmutable;
use Laravel\Passport\Client;
use Laravel\Passport\Contracts\OAuthenticatable;

interface SessionIdResolver
{
    /**
     * Return the stable `sid` for the current request and record the authentication
     * time when known.
     */
    public function forCurrentRequest(OAuthenticatable $user, Client $client, ?DateTimeImmutable $authTime): string;

    /**
     * Recover an active session and mark it as seen when a refresh token is used.
     *
     * @return array{sid: string, auth_time: ?int}|null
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
