<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Oidc;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Laravel\Passport\Client;
use Laravel\Passport\Contracts\OAuthenticatable;
use RuntimeException;

class UserProvider
{
    public function name(): ?string
    {
        $guard = config('passport.guard');
        $provider = is_string($guard) ? config("auth.guards.{$guard}.provider") : null;

        return is_string($provider) ? $provider : null;
    }

    public function acceptsClient(Client $client): bool
    {
        return $this->acceptsProvider($client->provider);
    }

    public function acceptsUser(OAuthenticatable $user): bool
    {
        return $user::class === $this->model();
    }

    public function acceptsProvider(?string $provider): bool
    {
        return $provider === null ? $this->allowsLegacyIdentity() : $provider === $this->name();
    }

    public function constrainRecords(Builder $query): void
    {
        $query->where(function (Builder $query): void {
            $query->where('oidc_provider', $this->name());

            if ($this->allowsLegacyIdentity()) {
                $query->orWhereNull('oidc_provider');
            }
        });
    }

    public function findById(int|string $identifier): ?OAuthenticatable
    {
        return $this->model()::query()->find($identifier);
    }

    private function allowsLegacyIdentity(): bool
    {
        // Records without a provider resolve through Passport's `api` guard fallback and are accepted by every
        // Passport guard, so they are only unambiguous when all of these use the issuer's provider.
        return in_array(config('auth.guards.api.provider'), [null, $this->name()], true)
            && collect((array) config('auth.guards', []))
                ->where('driver', 'passport')
                ->every(fn (array $guard): bool => ($guard['provider'] ?? null) === $this->name());
    }

    /**
     * @return class-string<Model&OAuthenticatable>
     */
    private function model(): string
    {
        $provider = $this->name();
        $model = $provider !== null ? config("auth.providers.{$provider}.model") : null;

        if (! is_string($model) || ! is_a($model, Model::class, allow_string: true)
            || ! is_a($model, OAuthenticatable::class, allow_string: true)) {
            throw new RuntimeException(
                'The user provider of the `passport.guard` guard must use an Eloquent model that implements '
                .OAuthenticatable::class.'.',
            );
        }

        return $model;
    }
}
