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
        $provider = $this->userProvider->name();
        $sessions = OidcSession::query()->useWritePdo()->where('user_id', $userId);
        $this->userProvider->constrainRecords($sessions);
        $sessionIds = $sessions->pluck('id');

        $token = Passport::token();
        $token->getConnection()->transaction(function () use ($token, $userId, $provider, $sessionIds): void {
            $access = $token->newQuery()->useWritePdo()->where('user_id', $userId);
            $key = $token->getKeyName();
            $issuerAccessIds = (clone $access)->where('oidc_provider', $provider)->pluck($key);

            $refresh = Passport::refreshToken()->newQuery()->useWritePdo();
            $this->userProvider->constrainRecords($refresh);
            $linkedAccessIds = (clone $refresh)->whereIn('oidc_session_id', $sessionIds)->pluck('access_token_id');

            $refresh->where(function (Builder $query) use ($sessionIds, $issuerAccessIds): void {
                $query->whereIn('oidc_session_id', $sessionIds)->orWhereIn('access_token_id', $issuerAccessIds);
            })->where('revoked', false)->update(['revoked' => true]);

            $access->where(function (Builder $query) use ($key, $provider, $linkedAccessIds): void {
                $query->where('oidc_provider', $provider)
                    ->orWhere(function (Builder $linked) use ($key, $linkedAccessIds): void {
                        $linked->whereNull('oidc_provider')->whereIn($key, $linkedAccessIds);
                    });
            })->where('revoked', false)->update(['revoked' => true]);
        });
    }
}
