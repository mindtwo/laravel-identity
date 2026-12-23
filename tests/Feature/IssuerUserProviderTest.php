<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Tests\Feature;

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Auth\User;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Once;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\Client;
use Laravel\Passport\Contracts\OAuthenticatable;
use Laravel\Passport\Passport;
use Laravel\Passport\TransientToken;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\Token\Plain;
use Mindtwo\LaravelIdentity\Contracts\ClaimProvider;
use Mindtwo\LaravelIdentity\Contracts\SessionIdResolver;
use Mindtwo\LaravelIdentity\Logout\FrontChannelOrchestrator;
use Mindtwo\LaravelIdentity\Logout\RevokeOidcTokensOnLogout;
use Mindtwo\LaravelIdentity\Oidc\UserProvider;
use Mindtwo\LaravelIdentity\Session\OidcSession;
use Mindtwo\LaravelIdentity\Tests\Fixtures\OtherTestUser;
use Mindtwo\LaravelIdentity\Tests\Fixtures\TestClient;
use Mindtwo\LaravelIdentity\Tests\Fixtures\TestUser;
use Mindtwo\LaravelIdentity\Tests\TestCase;
use RuntimeException;

final class IssuerUserProviderTest extends TestCase
{
    private const string REDIRECT_URI = 'https://app.example.com/callback';

    public function test_oidc_endpoints_use_the_browser_provider_with_overlapping_user_ids(): void
    {
        $claims = new class implements ClaimProvider {
            public function getClaims(OAuthenticatable $user, array $scopes): array
            {
                return ['email' => $user->email];
            }

            public function handles(): array
            {
                return ['email'];
            }
        };
        $this->app->instance($claims::class, $claims);
        $this->app->tag($claims::class, 'identity.claims');

        $user = $this->createOverlappingUsers();
        $client = $this->client();
        $grant = $this->signIn($client, $user);

        $this->assertIdTokenEmail($grant, $user->email);
        $refreshed = $this->refresh($client, $grant->json('refresh_token'));
        $refreshed->assertOk();
        $this->assertIdTokenEmail($refreshed, $user->email);

        $accessToken = $refreshed->json('access_token');

        $this->withToken($accessToken)->getJson('/oauth/userinfo')
            ->assertOk()
            ->assertJsonPath('email', $user->email);

        Auth::forgetGuards();
        config(['auth.guards.api.provider' => 'other']);

        $this->getJson('/oauth/userinfo')->assertUnauthorized();

        $this->withBasicAuth((string) $client->getKey(), $client->plainSecret)
            ->postJson('/oauth/introspect', ['token' => $accessToken])
            ->assertOk()
            ->assertJsonPath('active', true)
            ->assertJsonPath('username', $user->email);
    }

    public function test_a_downscoped_refresh_keeps_the_provider_of_its_grant(): void
    {
        $user = $this->createOverlappingUsers();
        $client = $this->client();
        $grant = $this->signIn($client, $user);
        config(['auth.guards.web.provider' => 'other']);

        $refreshed = $this->postJson('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => (string) $client->getKey(),
            'client_secret' => $client->plainSecret,
            'refresh_token' => $grant->json('refresh_token'),
            'scope' => 'email',
        ])->assertOk();
        $token = new Parser(new JoseEncoder)->parse($refreshed->json('access_token'));
        $this->assertInstanceOf(Plain::class, $token);

        $this->assertSame('users', Passport::token()->newQuery()->find($token->claims()->get('jti'))?->oidc_provider);
    }

    public function test_a_provider_model_without_oauthenticatable_fails_loudly(): void
    {
        config(['auth.providers.users.model' => User::class]);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('must use an Eloquent model that implements');

        $this->app->make(UserProvider::class)->acceptsUser(new TestUser);
    }

    public function test_oidc_authorization_requires_a_client_assigned_to_the_issuer_provider(): void
    {
        $user = $this->createOverlappingUsers();

        foreach (['other', null] as $provider) {
            $client = $this->client(['provider' => $provider]);

            $this->authorize($client, $user)->assertUnauthorized();
        }

        $this->assertFalse(OidcSession::query()->exists());
        $this->assertFalse(Passport::authCode()->newQuery()->exists());
    }

    public function test_a_provider_without_a_passport_guard_keeps_legacy_clients_working(): void
    {
        config(['auth.guards' => Arr::except(config('auth.guards'), 'other-api')]);
        $user = $this->createOverlappingUsers();

        $this->authorize($this->client(['provider' => null]), $user)->assertRedirect();
    }

    public function test_a_non_passport_api_guard_on_another_provider_rejects_legacy_clients(): void
    {
        // Passport resolves users of clients without a provider through the `api` guard, whatever its driver.
        config([
            'auth.guards' => Arr::except(config('auth.guards'), 'other-api'),
            'auth.guards.api' => ['driver' => 'session', 'provider' => 'other'],
        ]);
        $user = $this->createOverlappingUsers();

        $this->authorize($this->client(['provider' => null]), $user)->assertUnauthorized();
        $this->assertFalse(Passport::authCode()->newQuery()->exists());
    }

    public function test_userinfo_requires_a_bearer_token_when_the_app_has_multiple_providers(): void
    {
        $user = $this->createOverlappingUsers();
        $this->actingAs($user->withAccessToken(new TransientToken), 'api');

        $this->getJson('/oauth/userinfo')->assertForbidden();
    }

    public function test_ambiguous_legacy_tokens_do_not_supply_identity_or_consent(): void
    {
        $user = $this->createOverlappingUsers();
        $client = $this->client();
        $grant = $this->signIn($client, $user);
        $accessToken = $grant->json('access_token');
        Passport::token()->newQuery()->update(['oidc_provider' => null]);
        Passport::refreshToken()->newQuery()->update(['oidc_provider' => null]);

        $this->withToken($accessToken)->getJson('/oauth/userinfo')->assertForbidden();

        $this->withBasicAuth((string) $client->getKey(), $client->plainSecret)
            ->postJson('/oauth/introspect', ['token' => $accessToken])
            ->assertOk()
            ->assertJsonPath('active', true)
            ->assertJsonMissingPath('sub')
            ->assertJsonMissingPath('username');

        $client->forceFill(['first_party' => false])->save();
        Once::flush();
        $silent = $this->authorize($client, $user, ['prompt' => 'none'])->assertRedirect();
        $this->assertStringContainsString('error=consent_required', $silent->headers->get('Location'));

        $this->refresh($client, $grant->json('refresh_token'))
            ->assertBadRequest()
            ->assertJsonPath('error', 'invalid_grant')
            ->assertJsonMissingPath('id_token');
        $this->assertSame(1, Passport::token()->newQuery()->count());
    }

    public function test_logout_only_finds_and_revokes_sessions_from_the_issuer_provider(): void
    {
        $user = $this->createOverlappingUsers();
        $client = $this->client([
            'frontchannel_logout_uri' => 'https://app.example.com/logout',
            'frontchannel_logout_session_required' => true,
        ]);
        $grant = $this->signIn($client, $user);

        $session = OidcSession::query()->sole();
        $this->assertSame('users', $session->oidc_provider);
        $otherSession = $session->replicate()->fill(['oidc_provider' => 'other']);
        $otherSession->save();
        $legacySession = $session->replicate()->fill(['oidc_provider' => null]);
        $legacySession->save();

        $resolver = $this->app->make(SessionIdResolver::class);
        $this->assertSame((string) $user->getKey(), (string) $resolver->findActiveSessionUserId($session->id, $client));
        $this->assertNull($resolver->findActiveSessionUserId($otherSession->id, $client));
        $this->assertNull($resolver->findActiveSessionUserId($legacySession->id, $client));

        $this->assertSame(
            ['https://app.example.com/logout?'.http_build_query(['iss' => config('app.url'), 'sid' => $session->id])],
            $this->app->make(FrontChannelOrchestrator::class)->buildIframeUrls($user),
        );

        $request = ['id_token_hint' => $grant->json('id_token')];
        $session->update(['oidc_provider' => null]);
        $this->actingAs($user, 'web')->post('/oauth/logout', $request)->assertForbidden();
        $this->assertNull($session->refresh()->revoked_at);

        $session->update(['oidc_provider' => 'users']);
        $this->post('/oauth/logout', $request)->assertOk();
        $this->assertNotNull($session->refresh()->revoked_at);
        $this->assertNull($otherSession->refresh()->revoked_at);
        $this->assertNull($legacySession->refresh()->revoked_at);
    }

    public function test_opt_in_logout_preserves_tokens_for_an_overlapping_id_from_another_provider(): void
    {
        $this->app->tag(RevokeOidcTokensOnLogout::class, 'identity.logout_listeners');
        $user = $this->createOverlappingUsers();
        $this->signIn($this->client(), $user);
        $access = Passport::token()->newQuery()->sole();
        $refresh = Passport::refreshToken()->newQuery()->sole();
        $client = $this->client(['provider' => 'other']);

        $otherSession = OidcSession::query()->sole()->replicate()->fill([
            'oidc_provider' => 'other',
            'client_id' => $client->getKey(),
        ]);
        $otherSession->save();
        $otherAccess = $access->replicate()->forceFill([
            'id' => str_repeat('a', 80),
            'client_id' => $client->getKey(),
            'oidc_provider' => 'other',
        ]);
        $otherAccess->save();
        $otherRefresh = $refresh->replicate()->forceFill([
            'id' => str_repeat('b', 80),
            'access_token_id' => $otherAccess->getKey(),
            'oidc_session_id' => $otherSession->id,
            'oidc_provider' => 'other',
        ]);
        $otherRefresh->save();

        $this->post('/oauth/logout')->assertRedirect('/');

        $this->assertTrue($access->refresh()->revoked);
        $this->assertTrue($refresh->refresh()->revoked);
        $this->assertFalse($otherAccess->refresh()->revoked);
        $this->assertFalse($otherRefresh->refresh()->revoked);
    }

    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);
        Passport::useClientModel(TestClient::class);
        Passport::authorizationView('passport::authorize');

        $app['config']->set('auth.providers', [
            'other' => ['driver' => 'eloquent', 'model' => OtherTestUser::class],
            'users' => ['driver' => 'eloquent', 'model' => TestUser::class],
        ]);
        $app['config']->set('auth.guards.other-api', ['driver' => 'passport', 'provider' => 'other']);
    }

    protected function defineDatabaseMigrations(): void
    {
        parent::defineDatabaseMigrations();
        Schema::create('other_users', function (Blueprint $table): void {
            $table->id();
            $table->string('name');
            $table->string('email');
            $table->string('password');
            $table->timestamps();
        });
        $this->artisan('passport:keys', ['--force' => true])->run();
    }

    private function createOverlappingUsers(): TestUser
    {
        $user = TestUser::query()->create([
            'name' => 'Ada',
            'email' => 'ada@example.com',
            'password' => bcrypt('secret'),
        ]);
        $other = OtherTestUser::query()->create([
            'name' => 'Grace',
            'email' => 'grace@example.com',
            'password' => bcrypt('secret'),
        ]);
        $this->assertSame($user->getKey(), $other->getKey());

        return $user;
    }

    private function client(array $overrides = []): Client
    {
        return Client::factory()->create(array_replace([
            'redirect_uris' => [self::REDIRECT_URI],
            'first_party' => true,
            'provider' => 'users',
        ], $overrides));
    }

    private function authorize(Client $client, TestUser $user, array $parameters = []): TestResponse
    {
        return $this->actingAs($user, 'web')->get(route('passport.authorizations.authorize', [
            'client_id' => $client->getKey(),
            'redirect_uri' => self::REDIRECT_URI,
            'response_type' => 'code',
            'scope' => 'openid email',
            ...$parameters,
        ]));
    }

    private function signIn(Client $client, TestUser $user): TestResponse
    {
        $auth = $this->authorize($client, $user)->assertRedirect();
        parse_str((string) parse_url($auth->headers->get('Location'), PHP_URL_QUERY), $params);

        return $this->postJson('/oauth/token', [
            'grant_type' => 'authorization_code',
            'client_id' => (string) $client->getKey(),
            'client_secret' => $client->plainSecret,
            'redirect_uri' => self::REDIRECT_URI,
            'code' => $params['code'],
        ])->assertOk();
    }

    private function refresh(Client $client, string $token): TestResponse
    {
        return $this->postJson('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => (string) $client->getKey(),
            'client_secret' => $client->plainSecret,
            'refresh_token' => $token,
        ]);
    }

    private function assertIdTokenEmail(TestResponse $response, string $email): void
    {
        $token = new Parser(new JoseEncoder)->parse($response->json('id_token'));
        $this->assertInstanceOf(Plain::class, $token);
        $this->assertSame($email, $token->claims()->get('email'));
    }
}
