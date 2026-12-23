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
    public function __construct(
        private UserProvider $userProvider,
    ) {}

    public function handle(UserLoggedOut $event): void
    {
        if (! $this->userProvider->acceptsUser($event->user)) {
            return;
        }

        $userId = $event->user->getAuthIdentifier();
        $token = Passport::token();
        $access = $token->newQuery()->useWritePdo()
            ->where('user_id', $userId)
            ->where('oidc_provider', $this->userProvider->name());
        $sessions = OidcSession::query()->useWritePdo()->where('user_id', $userId);
        $this->userProvider->constrainRecords($sessions);
        $refresh = Passport::refreshToken()->newQuery()->useWritePdo();
        $this->userProvider->constrainRecords($refresh);

        $token->getConnection()->transaction(function () use ($access, $sessions, $refresh, $token): void {
            // Refresh tokens can outlive a purged access token, so the session also links them to the user.
            $this->revoke((clone $refresh)->where(fn (Builder $query) => $query
                ->whereIn('access_token_id', (clone $access)->select($token->getKeyName()))
                ->orWhereIn('oidc_session_id', $sessions->select('id'))));
            $this->revoke($access);
        });
    }

    private function revoke(Builder $tokens): void
    {
        $tokens->where('revoked', false)->update(['revoked' => true]);
    }
}
