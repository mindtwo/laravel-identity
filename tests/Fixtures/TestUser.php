<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Tests\Fixtures;

use DateTimeInterface;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Laravel\Passport\Contracts\OAuthenticatable;
use Laravel\Passport\HasApiTokens;
use Mindtwo\LaravelIdentity\Contracts\ClaimProvider;
use Mindtwo\LaravelIdentity\Oidc\AuthRequestContext;

class TestUser extends Authenticatable implements ClaimProvider, OAuthenticatable
{
    use HasApiTokens;
    protected $table = 'users';
    protected $fillable = ['name', 'email', 'password'];
    protected $hidden = ['password', 'remember_token'];

    public function recordAuthenticationTime(DateTimeInterface $time): void
    {
        session()->put(AuthRequestContext::SESSION_AUTHENTICATION, [
            'guard' => 'web',
            'user' => (string) $this->getAuthIdentifier(),
            'at' => $time->getTimestamp(),
        ]);
        session()->save();
    }

    public function getClaims(OAuthenticatable $user, array $scopes): array
    {
        return array_filter([
            'name' => $this->name,
            'email' => $this->email,
            'email_verified' => true,
        ]);
    }

    public function handles(): array
    {
        return ['profile', 'email'];
    }
}
