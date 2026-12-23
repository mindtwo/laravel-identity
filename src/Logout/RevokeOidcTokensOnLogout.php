<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Logout;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Collection;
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
            $this->revoke((clone $refresh)->whereIn(
                'access_token_id',
                (clone $access)->select($token->getKeyName()),
            ));

            // Refresh tokens can outlive a purged access token, so the session also links them to the user.
            // Not a subquery: PostgreSQL can't compare the string oidc_session_id with the uuid id.
            $sessions->select('id')->chunkById(500, function (Collection $chunk) use ($refresh): void {
                $this->revoke((clone $refresh)->whereIn('oidc_session_id', $chunk->modelKeys()));
            });

            $this->revoke($access);
        });
    }

    private function revoke(Builder $tokens): void
    {
        $tokens->where('revoked', false)->update(['revoked' => true]);
    }
}
