<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Logout;

use Illuminate\Database\Eloquent\Builder;
use Laravel\Passport\Passport;
use Mindtwo\LaravelIdentity\Contracts\LogoutEventListener;
use Mindtwo\LaravelIdentity\Events\UserLoggedOut;
use Mindtwo\LaravelIdentity\Oidc\UserProvider;
use Mindtwo\LaravelIdentity\Session\OidcSession;

final readonly class RevokeOidcTokensOnLogout implements LogoutEventListener
{
    private const int ID_BATCH_SIZE = 500;

    public function __construct(
        private UserProvider $userProvider,
    ) {}

    public function handle(UserLoggedOut $event): void
    {
        if (! $this->userProvider->acceptsUser($event->user)) {
            return;
        }

        $userId = $event->user->getAuthIdentifier();
        $sessions = OidcSession::query()->useWritePdo()->where('user_id', $userId);
        $this->userProvider->constrainRecords($sessions);

        $token = Passport::token();
        $accessKey = $token->getKeyName();
        $access = $token->newQuery()->useWritePdo()->where('user_id', $userId);
        $refresh = Passport::refreshToken()->newQuery()->useWritePdo();
        $this->userProvider->constrainRecords($refresh);

        $token->getConnection()->transaction(function () use ($access, $refresh, $sessions, $accessKey): void {
            $this->revokeIssuerGrants($access, $refresh, $accessKey);
            $this->revokeSessionGrants($sessions, $access, $refresh, $accessKey);
        });
    }

    private function revokeIssuerGrants(Builder $access, Builder $refresh, string $accessKey): void
    {
        $issuerAccess = (clone $access)->where('oidc_provider', $this->userProvider->name());
        $this->revokeLinked($refresh, 'access_token_id', $issuerAccess, $accessKey);
        $this->revoke($issuerAccess);
    }

    private function revokeSessionGrants(Builder $sessions, Builder $access, Builder $refresh, string $accessKey): void
    {
        $downscopedAccess = (clone $access)->whereNull('oidc_provider');

        foreach ($this->matchingIds($sessions, 'id', $refresh) as $sessionIds) {
            $sessionRefresh = (clone $refresh)->whereIn('oidc_session_id', $sessionIds);
            $this->revoke(clone $sessionRefresh);

            // Revoked refresh records can still link downscoped access tokens to the session.
            $this->revokeLinked($downscopedAccess, $accessKey, $sessionRefresh, 'access_token_id');
        }
    }

    private function revokeLinked(Builder $tokens, string $key, Builder $reference, string $referenceKey): void
    {
        foreach ($this->matchingIds($reference, $referenceKey, $tokens) as $ids) {
            $this->revoke((clone $tokens)->whereIn($key, $ids));
        }
    }

    private function revoke(Builder $tokens): void
    {
        $tokens->where('revoked', false)->update(['revoked' => true]);
    }

    private function matchingIds(Builder $reference, string $key, Builder $target): iterable
    {
        $ids = (clone $reference)->select($key);

        if ($reference->getModel()->getConnection() === $target->getModel()->getConnection()) {
            yield $ids;

            return;
        }

        $batches = $ids->distinct()->lazyById(self::ID_BATCH_SIZE, $key)->pluck($key)->chunk(self::ID_BATCH_SIZE);

        foreach ($batches as $batch) {
            yield $batch->all();
        }
    }
}
