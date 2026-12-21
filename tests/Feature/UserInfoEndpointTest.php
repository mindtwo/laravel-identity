<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Tests\Feature;

use Laravel\Passport\Contracts\OAuthenticatable;
use Laravel\Passport\Passport;
use Laravel\Passport\TransientToken;
use Mindtwo\LaravelIdentity\Contracts\ClaimProvider;
use Mindtwo\LaravelIdentity\Tests\Fixtures\TestUser;
use Mindtwo\LaravelIdentity\Tests\TestCase;

class UserInfoEndpointTest extends TestCase
{
    public function test_returns_sub_for_a_token_with_openid_scope(): void
    {
        $user = $this->user();
        Passport::actingAs($user, ['openid'], 'api');

        $response = $this->getJson('/oauth/userinfo');

        $response->assertOk();
        $response->assertJson(['sub' => (string) $user->getAuthIdentifier()]);
        $response->assertHeader('Cache-Control', 'no-store, private');
    }

    public function test_returns_the_claims_the_token_scopes_grant(): void
    {
        $provider = new class implements ClaimProvider {
            public function getClaims(OAuthenticatable $user, array $scopes): array
            {
                return ['email' => $user->email];
            }

            public function handles(): array
            {
                return ['email'];
            }
        };
        $this->app->tag([$provider::class], 'identity.claims');
        $this->app->bind($provider::class, fn () => $provider);

        $user = $this->user();
        Passport::actingAs($user, ['openid', 'email'], 'api');

        $this->getJson('/oauth/userinfo')
            ->assertOk()
            ->assertJson(['sub' => (string) $user->getAuthIdentifier(), 'email' => 'ada@example.com']);
    }

    public function test_a_first_party_cookie_token_gets_only_the_subject(): void
    {
        $user = $this->user();
        $this->actingAs($user->withAccessToken(new TransientToken), 'api');

        // A transient token carries no scopes, so it gets no claims beyond `sub`.
        $this->getJson('/oauth/userinfo')
            ->assertOk()
            ->assertExactJson(['sub' => (string) $user->getAuthIdentifier()]);
    }

    public function test_requires_the_openid_scope(): void
    {
        Passport::actingAs($this->user(), [], 'api');

        $this->getJson('/oauth/userinfo')->assertForbidden();
    }

    public function test_requires_authentication(): void
    {
        $this->getJson('/oauth/userinfo')->assertUnauthorized();
    }

    private function user(): TestUser
    {
        return TestUser::query()->create([
            'name' => 'Ada Lovelace',
            'email' => 'ada@example.com',
            'password' => bcrypt('secret'),
        ]);
    }
}
