<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Tests\Feature;

use DateTimeImmutable;
use Illuminate\Support\Facades\DB;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Token\DataSet;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\Token\Plain;
use Mindtwo\LaravelIdentity\Contracts\SessionIdResolver;
use Mindtwo\LaravelIdentity\Events\UserLoggedOut;
use Mindtwo\LaravelIdentity\Logout\RevokeOidcTokensOnLogout;
use Mindtwo\LaravelIdentity\Session\OidcSession;
use Mindtwo\LaravelIdentity\Tests\Fixtures\TestClient;
use Mindtwo\LaravelIdentity\Tests\Fixtures\TestUser;
use Mindtwo\LaravelIdentity\Tests\TestCase;
use PHPUnit\Framework\Attributes\TestWith;

final class RefreshTokenIdTokenTest extends TestCase
{
    public function test_opt_in_logout_revokes_access_and_refresh_tokens_for_the_users_oidc_grants(): void
    {
        $this->app->tag(RevokeOidcTokensOnLogout::class, 'identity.logout_listeners');
        [$client, $initial, $user] = $this->signIn('openid profile');
        $downscoped = $this->refresh($client, $initial->json('refresh_token'), 'profile')->assertOk();
        $oidc = $this->authorizeClient($client, $user)->assertOk();
        $plainOauth = $this->authorizeClient($client, $user, 'profile')->assertOk();
        $otherUser = TestUser::query()->create([
            'name' => 'Other user',
            'email' => 'other@example.com',
            'password' => bcrypt('secret'),
        ]);
        $unrelated = $this->authorizeClient($client, $otherUser)->assertOk();

        $this->actingAs($user, 'web')->post(route('identity.end_session.confirm'))->assertRedirect('/');

        $this->withToken($oidc->json('access_token'))->getJson('/oauth/userinfo')->assertUnauthorized();
        $this->withoutHeader('Authorization');
        $this->refresh($client, $oidc->json('refresh_token'))
            ->assertBadRequest()
            ->assertJsonPath('error', 'invalid_grant');
        $this->refresh($client, $downscoped->json('refresh_token'), 'profile')
            ->assertBadRequest()
            ->assertJsonPath('error', 'invalid_grant');

        $this->withBasicAuth((string) $client->getKey(), $client->plainSecret);
        $this->postJson('/oauth/introspect', ['token' => $downscoped->json('access_token')])
            ->assertOk()
            ->assertExactJson(['active' => false]);
        $this->postJson('/oauth/introspect', ['token' => $plainOauth->json('access_token')])
            ->assertOk()
            ->assertJsonPath('active', true);
        $this->postJson('/oauth/introspect', ['token' => $unrelated->json('access_token')])
            ->assertOk()
            ->assertJsonPath('active', true);

        $this->withoutHeader('Authorization');
        $this->refresh($client, $plainOauth->json('refresh_token'), 'profile')->assertOk();
        $this->refresh($client, $unrelated->json('refresh_token'))->assertOk();
    }

    public function test_opt_in_logout_revokes_a_refresh_token_after_the_access_token_is_purged(): void
    {
        $this->app->tag(RevokeOidcTokensOnLogout::class, 'identity.logout_listeners');
        [$client, $initial] = $this->signIn();
        Passport::token()->newQuery()->sole()->delete();
        $this->assertTrue(Passport::refreshToken()->newQuery()->exists());

        $this->post(route('identity.end_session.confirm'))->assertRedirect('/');

        $this->refresh($client, $initial->json('refresh_token'))
            ->assertBadRequest()
            ->assertJsonPath('error', 'invalid_grant');
    }

    #[TestWith([false])]
    #[TestWith([true])]
    public function test_logout_revokes_grants_without_binding_the_full_session_history(bool $separateSessions): void
    {
        [$client, $initial, $user] = $this->signIn('openid profile');
        $this->refresh($client, $initial->json('refresh_token'), 'profile')->assertOk();
        $session = OidcSession::query()->sole()->getAttributes();

        try {
            if ($separateSessions) {
                config([
                    'passport.connection' => 'testing',
                    'database.connections.sessions' => config('database.connections.testing'),
                    'database.default' => 'sessions',
                ]);
                $migrations = __DIR__.'/../../database/migrations';
                (require $migrations.'/create_oidc_sessions_table.php.stub')->up();
                (require $migrations.'/record_oidc_provider_on_grants_and_sessions.php.stub')->up();
                OidcSession::query()->insert($session);
            }

            OidcSession::query()->insert(array_map(
                fn (int $number): array => array_replace($session, [
                    'id' => sprintf('00000000-0000-4000-8000-%012x', $number),
                ]),
                range(1, 510),
            ));

            DB::connection('testing')->beforeExecuting(function (string $query, array $bindings): void {
                $this->assertLessThanOrEqual(505, count($bindings), $query);
            });

            $this->app->make(RevokeOidcTokensOnLogout::class)->handle(new UserLoggedOut($user, null));
        } finally {
            config(['database.default' => 'testing']);
        }

        $this->assertFalse(Passport::token()->newQuery()->where('revoked', false)->exists());
        $this->assertFalse(Passport::refreshToken()->newQuery()->where('revoked', false)->exists());
    }

    public function test_logout_keeps_passport_tokens_valid_without_the_opt_in_listener(): void
    {
        [$client, $initial] = $this->signIn();

        $this->post(route('identity.end_session.confirm'))->assertRedirect('/');
        $this->assertNotNull(OidcSession::query()->sole()->revoked_at);

        $this->withToken($initial->json('access_token'))->getJson('/oauth/userinfo')->assertOk();
        $this->withoutHeader('Authorization');
        $this->refresh($client, $initial->json('refresh_token'))->assertOk();
    }

    public function test_refreshing_an_openid_token_reissues_an_id_token(): void
    {
        $client = Client::factory()->create([
            'redirect_uris' => ['https://app.example.com/cb'],
            'first_party' => true,
        ]);

        $user = TestUser::query()->create([
            'name' => 'Test',
            'email' => 'test@example.com',
            'password' => bcrypt('secret'),
        ]);

        $authResponse = $this->actingAs($user)->get(route('passport.authorizations.authorize', [
            'client_id' => $client->getKey(),
            'redirect_uri' => 'https://app.example.com/cb',
            'response_type' => 'code',
            'scope' => 'openid',
        ]));

        parse_str((string) parse_url((string) $authResponse->headers->get('Location'), PHP_URL_QUERY), $params);

        $refreshToken = $this->post('/oauth/token', [
            'grant_type' => 'authorization_code',
            'client_id' => (string) $client->getKey(),
            'client_secret' => $client->plainSecret,
            'redirect_uri' => 'https://app.example.com/cb',
            'code' => $params['code'],
        ])->json('refresh_token');

        $this->assertNotNull($refreshToken);

        $refreshed = $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'refresh_token' => $refreshToken,
            'client_id' => (string) $client->getKey(),
            'client_secret' => $client->plainSecret,
            'scope' => 'openid',
        ]);

        $refreshed->assertOk();
        $idToken = $refreshed->json('id_token');
        $this->assertNotNull($idToken, 'Refreshed response should include a new id_token.');

        $parsed = new Parser(new JoseEncoder)->parse($idToken);
        $this->assertInstanceOf(Plain::class, $parsed);
        $this->assertSame((string) $user->getAuthIdentifier(), $parsed->claims()->get('sub'));
    }

    public function test_refreshed_id_token_preserves_original_auth_time_and_sid(): void
    {
        $client = Client::factory()->create([
            'redirect_uris' => ['https://app.example.com/cb'],
            'first_party' => true,
            'frontchannel_logout_uri' => 'https://app.example.com/fc-logout',
            'frontchannel_logout_session_required' => true,
        ]);

        $user = TestUser::query()->create([
            'name' => 'Test',
            'email' => 'test@example.com',
            'password' => bcrypt('secret'),
        ]);

        // Pin the original authentication moment to a fixed point in the past.
        $originalAuthTime = new DateTimeImmutable('2020-01-02T03:04:05+00:00');
        $user->recordAuthenticationTime($originalAuthTime);

        $authResponse = $this->actingAs($user)->get(route('passport.authorizations.authorize', [
            'client_id' => $client->getKey(),
            'redirect_uri' => 'https://app.example.com/cb',
            'response_type' => 'code',
            'scope' => 'openid',
        ]));

        parse_str((string) parse_url((string) $authResponse->headers->get('Location'), PHP_URL_QUERY), $params);

        $initial = $this->post('/oauth/token', [
            'grant_type' => 'authorization_code',
            'client_id' => (string) $client->getKey(),
            'client_secret' => $client->plainSecret,
            'redirect_uri' => 'https://app.example.com/cb',
            'code' => $params['code'],
        ]);

        $initialClaims = new Parser(new JoseEncoder)->parse($initial->json('id_token'))->claims();
        $this->assertSame($originalAuthTime->getTimestamp(), $initialClaims->get('auth_time'));
        $originalSid = $initialClaims->get('sid');
        $this->assertNotEmpty($originalSid);

        $refreshed = $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'refresh_token' => $initial->json('refresh_token'),
            'client_id' => (string) $client->getKey(),
            'client_secret' => $client->plainSecret,
            'scope' => 'openid',
        ]);

        $refreshedClaims = new Parser(new JoseEncoder)->parse($refreshed->json('id_token'))->claims();

        // Core 1.0 §12.2: auth_time MUST be the original authentication time, and
        // the session identifier MUST stay correlated for front-channel logout.
        $this->assertSame(
            $originalAuthTime->getTimestamp(),
            $refreshedClaims->get('auth_time'),
            'Refreshed id_token must preserve the original auth_time.',
        );
        $this->assertSame($originalSid, $refreshedClaims->get('sid'));
    }

    public function test_refreshing_marks_the_oidc_session_as_seen(): void
    {
        [$client, $initial] = $this->signIn();
        $this->travel(10)->days();

        $this->refresh($client, $initial->json('refresh_token'))->assertOk();

        // A refresh is activity, so the session must not look idle to anything that prunes it.
        $this->assertTrue(OidcSession::query()->sole()->last_seen_at->isToday());
    }

    public function test_refreshing_without_openid_marks_the_oidc_session_as_seen(): void
    {
        [$client, $initial] = $this->signIn('openid profile');
        $session = OidcSession::query()->sole();
        $this->travel(10)->minutes();

        $this->refresh($client, $initial->json('refresh_token'), 'profile')
            ->assertOk()
            ->assertJsonStructure(['access_token', 'refresh_token'])
            ->assertJsonMissingPath('id_token');

        $this->assertSame(now()->getTimestamp(), $session->refresh()->last_seen_at->getTimestamp());
    }

    public function test_refreshing_an_older_session_keeps_its_own_auth_time_and_sid(): void
    {
        $this->travelTo('2026-01-01 10:00:00');
        [$client, $laptop, $user] = $this->signIn();
        $laptopClaims = $this->idTokenClaims($laptop);

        $this->travelTo('2026-01-01 10:20:00');
        $phone = $this->authorizeClient($client, $user);
        $this->assertNotSame($laptopClaims->get('sid'), $this->idTokenClaims($phone)->get('sid'));

        // Twice, because the second refresh starts from a token that was itself refreshed.
        $refreshed = $this->refresh($client, $laptop->json('refresh_token'));
        $refreshedAgain = $this->refresh($client, $refreshed->json('refresh_token'));

        foreach ([$refreshed, $refreshedAgain] as $response) {
            $claims = $this->idTokenClaims($response);
            $this->assertSame($laptopClaims->get('auth_time'), $claims->get('auth_time'));
            $this->assertSame($laptopClaims->get('sid'), $claims->get('sid'));
        }
    }

    public function test_refreshing_keeps_each_authorizations_auth_time_in_the_same_web_session(): void
    {
        $sessionId = str_repeat('a', 40);
        $this->withCookie(config('session.cookie'), $sessionId);
        session()->setId($sessionId);
        $this->travelTo('2026-01-01 10:00:00');
        [$client, $first, $user] = $this->signIn();
        $firstClaims = $this->idTokenClaims($first);

        $this->travelTo('2026-01-01 10:20:00');
        $second = $this->authorizeClient($client, $user);
        $secondClaims = $this->idTokenClaims($second);
        $this->assertSame($firstClaims->get('sid'), $secondClaims->get('sid'));
        $this->assertNotSame($firstClaims->get('auth_time'), $secondClaims->get('auth_time'));

        $firstRefresh = $this->refresh($client, $first->json('refresh_token'));
        $secondRefresh = $this->refresh($client, $second->json('refresh_token'));

        $this->assertSame($firstClaims->get('auth_time'), $this->idTokenClaims($firstRefresh)->get('auth_time'));
        $this->assertSame($secondClaims->get('auth_time'), $this->idTokenClaims($secondRefresh)->get('auth_time'));
    }

    public function test_clearing_legacy_refresh_time_preserves_the_grant_and_session_id(): void
    {
        [$client, $initial] = $this->signIn();
        $claims = $this->idTokenClaims($initial);
        $this->assertNotNull($claims->get('auth_time'));
        Passport::refreshToken()->newQuery()->whereNotNull('oidc_auth_time')->update(['oidc_auth_time' => null]);
        OidcSession::query()->whereNotNull('auth_time')->update(['auth_time' => null]);

        $refreshed = $this->idTokenClaims($this->refresh($client, $initial->json('refresh_token')));

        $this->assertFalse($refreshed->has('auth_time'));
        $this->assertSame($claims->get('sid'), $refreshed->get('sid'));
    }

    public function test_refreshing_keeps_session_claims_without_the_original_access_token(): void
    {
        [$client, $initial] = $this->signIn();
        $initialClaims = $this->idTokenClaims($initial);
        $originalSession = OidcSession::query()->sole();

        // Passport versions differ in whether they purge access tokens with active refresh tokens.
        Passport::token()->newQuery()->sole()->delete();
        $this->assertFalse(Passport::token()->newQuery()->exists());
        $this->assertTrue(Passport::refreshToken()->newQuery()->exists());

        $this->travel(1)->day();
        $refreshed = $this->refresh($client, $initial->json('refresh_token'));
        $refreshed->assertOk();
        $refreshedClaims = $this->idTokenClaims($refreshed);

        $this->assertSame($initialClaims->get('sid'), $refreshedClaims->get('sid'));
        $this->assertSame($initialClaims->get('auth_time'), $refreshedClaims->get('auth_time'));
        $this->assertTrue($originalSession->refresh()->last_seen_at->isToday());
    }

    public function test_refreshed_id_token_leaves_out_auth_time_without_an_oidc_session(): void
    {
        [$client, $initial] = $this->signIn();
        OidcSession::query()->delete();

        $refreshed = $this->refresh($client, $initial->json('refresh_token'));

        // Without the session, the original authentication time is unknown: stamping the refresh
        // time would claim an authentication that never happened.
        $claims = $this->idTokenClaims($refreshed);
        $this->assertFalse($claims->has('auth_time'));
        $this->assertFalse($claims->has('sid'));
    }

    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);
        Passport::useClientModel(TestClient::class);
        Passport::authorizationView('passport::authorize');
    }

    protected function defineDatabaseMigrations(): void
    {
        parent::defineDatabaseMigrations();
        $this->artisan('passport:keys', ['--force' => true])->run();
    }

    /**
     * @return array{Client, TestResponse, TestUser}
     */
    private function signIn(string $scope = 'openid'): array
    {
        $client = Client::factory()->create([
            'redirect_uris' => ['https://app.example.com/cb'],
            'first_party' => true,
        ]);
        $user = TestUser::query()->create([
            'name' => 'Test',
            'email' => 'test@example.com',
            'password' => bcrypt('secret'),
        ]);

        return [$client, $this->authorizeClient($client, $user, $scope), $user];
    }

    private function authorizeClient(Client $client, TestUser $user, string $scope = 'openid'): TestResponse
    {
        // Tests share one application, but the resolver keeps the request it was built with.
        $this->app->forgetInstance(SessionIdResolver::class);
        $user->recordAuthenticationTime(now());

        $authResponse = $this->actingAs($user)->get(route('passport.authorizations.authorize', [
            'client_id' => $client->getKey(),
            'redirect_uri' => 'https://app.example.com/cb',
            'response_type' => 'code',
            'scope' => $scope,
        ]));
        parse_str((string) parse_url((string) $authResponse->headers->get('Location'), PHP_URL_QUERY), $params);

        return $this->post('/oauth/token', [
            'grant_type' => 'authorization_code',
            'client_id' => (string) $client->getKey(),
            'client_secret' => $client->plainSecret,
            'redirect_uri' => 'https://app.example.com/cb',
            'code' => $params['code'],
        ]);
    }

    private function idTokenClaims(TestResponse $response): DataSet
    {
        $token = new Parser(new JoseEncoder)->parse($response->json('id_token'));
        $this->assertInstanceOf(Plain::class, $token);

        return $token->claims();
    }

    private function refresh(Client $client, string $refreshToken, string $scope = 'openid'): TestResponse
    {
        return $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'refresh_token' => $refreshToken,
            'client_id' => (string) $client->getKey(),
            'client_secret' => $client->plainSecret,
            'scope' => $scope,
        ]);
    }
}
