<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Tests\Feature;

use Illuminate\Support\Facades\Event;
use Illuminate\Support\Str;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use Mindtwo\LaravelIdentity\Contracts\LogoutEventListener;
use Mindtwo\LaravelIdentity\Contracts\SessionIdResolver;
use Mindtwo\LaravelIdentity\Events\UserLoggedOut;
use Mindtwo\LaravelIdentity\Session\OidcSession;
use Mindtwo\LaravelIdentity\Tests\Fixtures\TestClient;
use Mindtwo\LaravelIdentity\Tests\Fixtures\TestUser;
use Mindtwo\LaravelIdentity\Tests\TestCase;
use Mockery\MockInterface;

final class IdTokenHintLogoutTest extends TestCase
{
    public function test_logout_accepts_id_token_hint_for_a_pairwise_client(): void
    {
        $client = Client::factory()->create([
            'redirect_uris' => ['https://app.example.com/cb'],
            'post_logout_redirect_uris' => ['https://app.example.com/bye'],
            'first_party' => true,
            'subject_type' => 'pairwise',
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

        $idToken = $this->post('/oauth/token', [
            'grant_type' => 'authorization_code',
            'client_id' => (string) $client->getKey(),
            'client_secret' => $client->plainSecret,
            'redirect_uri' => 'https://app.example.com/cb',
            'code' => $params['code'],
        ])->json('id_token');

        $this->assertNotNull($idToken);
        // A third-party client needs the End-User's confirmation even with a valid hint.
        $client->forceFill(['first_party' => false])->save();

        $parameters = [
            'client_id' => (string) $client->getKey(),
            'id_token_hint' => $idToken,
            'post_logout_redirect_uri' => 'https://app.example.com/bye',
            'state' => 'xyz',
        ];

        Event::fake([UserLoggedOut::class]);
        $this->get(route('identity.end_session', $parameters))
            ->assertOk()
            ->assertSee('Confirm sign-out')
            ->assertSee('name="client_id" value="'.$client->getKey().'"', false)
            ->assertSee('name="id_token_hint" value="'.$idToken.'"', false)
            ->assertSee('name="post_logout_redirect_uri" value="https://app.example.com/bye"', false)
            ->assertSee('name="state" value="xyz"', false);

        Event::assertNotDispatched(UserLoggedOut::class);
        $this->assertAuthenticatedAs($user);
        $this->assertNull(OidcSession::query()->sole()->revoked_at);

        $this->post(route('identity.end_session.confirm'), $parameters)
            ->assertRedirect('https://app.example.com/bye?state=xyz');
        Event::assertDispatchedOnce(UserLoggedOut::class);
    }

    public function test_a_first_party_hint_for_the_current_session_logs_out_without_confirmation(): void
    {
        Event::fake([UserLoggedOut::class]);
        $client = $this->createClient();
        $user = $this->createUser();
        $idToken = $this->issueIdToken($client, $user);
        $browserSession = $this->bindHintedSessionToBrowser();

        $this->withCookie(config('session.cookie'), $browserSession)->get(route('identity.end_session', [
            'id_token_hint' => $idToken,
            'post_logout_redirect_uri' => 'https://app.example.com/bye',
            'state' => 'xyz',
        ]))->assertRedirect('https://app.example.com/bye?state=xyz');

        $this->assertGuest();
        Event::assertDispatchedOnce(UserLoggedOut::class);
        $this->assertNotNull(OidcSession::query()->sole()->revoked_at);
    }

    public function test_a_first_party_hint_from_another_browser_still_requires_confirmation(): void
    {
        $client = $this->createClient();
        $user = $this->createUser();
        $idToken = $this->issueIdToken($client, $user);
        $this->bindHintedSessionToBrowser();
        Event::fake([UserLoggedOut::class]);

        $this->withCookie(config('session.cookie'), Str::random(40))
            ->get(route('identity.end_session', ['id_token_hint' => $idToken]))
            ->assertOk()
            ->assertSee('Confirm sign-out');

        $this->assertAuthenticatedAs($user);
        Event::assertNotDispatched(UserLoggedOut::class);
        $this->assertNull(OidcSession::query()->sole()->revoked_at);
    }

    public function test_a_first_party_hint_for_an_ended_session_still_requires_confirmation(): void
    {
        $client = $this->createClient();
        $user = $this->createUser();
        $idToken = $this->issueIdToken($client, $user);
        $this->post(route('identity.end_session.confirm'), ['id_token_hint' => $idToken])->assertRedirect('/');
        $this->endWebSession();
        $this->issueIdToken($client, $user);
        Event::fake([UserLoggedOut::class]);

        $this->get(route('identity.end_session', ['id_token_hint' => $idToken]))
            ->assertOk()
            ->assertSee('Confirm sign-out');

        $this->assertAuthenticatedAs($user);
        Event::assertNotDispatched(UserLoggedOut::class);
    }

    public function test_logout_without_a_web_session_revokes_oidc_sessions_and_runs_the_listener(): void
    {
        Event::fake([UserLoggedOut::class]);
        $client = $this->createClient();
        $user = $this->createUser();
        $idToken = $this->issueIdToken($client, $user);
        $this->issueIdToken($this->createClient(), $user);
        $this->assertSame(2, OidcSession::query()->whereNull('revoked_at')->count());
        $this->endWebSession();

        $matchesLogout = fn (UserLoggedOut $event): bool => $user->is($event->user)
            && $client->is($event->initiatingClient);
        $listener = $this->mock(LogoutEventListener::class);
        $listener->shouldReceive('handle')->once()->withArgs($matchesLogout);
        $this->app->tag(LogoutEventListener::class, 'identity.logout_listeners');

        $this->get(route('identity.end_session', [
            'id_token_hint' => $idToken,
            'post_logout_redirect_uri' => 'https://app.example.com/bye',
            'state' => 'xyz',
        ]))->assertRedirect('https://app.example.com/bye?state=xyz');

        Event::assertDispatchedOnce(UserLoggedOut::class);
        Event::assertDispatched(UserLoggedOut::class, $matchesLogout);
        $this->assertSame(2, OidcSession::query()->whereNotNull('revoked_at')->count());
    }

    public function test_logout_without_a_web_session_resolves_the_owner_through_the_configured_resolver(): void
    {
        Event::fake([UserLoggedOut::class]);
        $client = $this->createClient();
        $user = $this->createUser();
        $sid = 'custom-session';

        $this->mock(SessionIdResolver::class, function (MockInterface $mock) use ($client, $user, $sid): void {
            $mock->shouldReceive('forCurrentRequest')->once()->andReturn($sid);
            $mock->shouldReceive('findActiveSessionUserId')
                ->once()
                ->withArgs(fn (string $id, Client $hintClient): bool => $id === $sid && $client->is($hintClient))
                ->andReturn($user->getKey());
            $mock->shouldReceive('invalidate')->once()->withArgs(fn (TestUser $owner): bool => $user->is($owner));
        });

        $idToken = $this->issueIdToken($client, $user);
        $this->assertFalse(OidcSession::query()->exists());
        $this->endWebSession();

        $this->get(route('identity.end_session', [
            'id_token_hint' => $idToken,
            'post_logout_redirect_uri' => 'https://app.example.com/bye',
        ]))->assertRedirect('https://app.example.com/bye');

        Event::assertDispatched(
            UserLoggedOut::class,
            fn (UserLoggedOut $event): bool => $user->is($event->user) && $client->is($event->initiatingClient),
        );
    }

    public function test_an_id_token_hint_of_an_ended_session_logs_nobody_out(): void
    {
        $client = $this->createClient();
        $user = $this->createUser();
        $idToken = $this->issueIdToken($client, $user);
        $this->post(route('identity.end_session.confirm'), ['id_token_hint' => $idToken])->assertRedirect('/');
        $this->endWebSession();

        // The user has signed in again since: a hint from an old URL or log must not end the new session.
        $this->issueIdToken($client, $user);
        $this->endWebSession();
        Event::fake([UserLoggedOut::class]);

        $this->get(route('identity.end_session', ['id_token_hint' => $idToken]))->assertRedirect('/');

        Event::assertNotDispatched(UserLoggedOut::class);
        $this->assertSame(1, OidcSession::query()->whereNull('revoked_at')->count());
    }

    public function test_logout_without_a_web_session_only_redirects_for_a_third_party_client(): void
    {
        Event::fake([UserLoggedOut::class]);
        $client = $this->createClient();
        $idToken = $this->issueIdToken($client, $this->createUser());
        // Not first-party any more, so the End-User would have to confirm the logout.
        $client->forceFill(['first_party' => false])->save();
        $this->endWebSession();

        $this->get(route('identity.end_session', ['id_token_hint' => $idToken]))->assertRedirect('/');

        Event::assertNotDispatched(UserLoggedOut::class);
        $this->assertNull(OidcSession::query()->sole()->revoked_at);
    }

    public function test_logout_rejects_a_client_outside_the_id_token_audience(): void
    {
        Event::fake([UserLoggedOut::class]);
        $user = $this->createUser();
        $client = $this->createClient();
        $idToken = $this->issueIdToken($client, $user);
        $client->forceFill(['first_party' => false])->save();
        $parameters = [
            'id_token_hint' => $idToken,
            'client_id' => (string) $this->createClient()->getKey(),
        ];

        $this->get(route('identity.end_session', $parameters))->assertBadRequest();
        $this->post(route('identity.end_session.confirm'), $parameters)->assertBadRequest();
        $this->assertAuthenticatedAs($user);

        $this->endWebSession();
        $this->get(route('identity.end_session', $parameters))->assertBadRequest();

        Event::assertNotDispatched(UserLoggedOut::class);
        $this->assertNull(OidcSession::query()->sole()->revoked_at);
    }

    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);
        Passport::useClientModel(TestClient::class);
        Passport::authorizationView('passport::authorize');
        $app['config']->set('identity.pairwise_salt', 'test-salt-123');
    }

    protected function defineDatabaseMigrations(): void
    {
        parent::defineDatabaseMigrations();
        $this->artisan('passport:keys', ['--force' => true])->run();
    }

    private function createClient(): Client
    {
        return Client::factory()->create([
            'redirect_uris' => ['https://app.example.com/cb'],
            'post_logout_redirect_uris' => ['https://app.example.com/bye'],
            'first_party' => true,
        ]);
    }

    private function createUser(): TestUser
    {
        return TestUser::query()->create([
            'name' => 'Test',
            'email' => 'test@example.com',
            'password' => bcrypt('secret'),
        ]);
    }

    private function issueIdToken(Client $client, TestUser $user): string
    {
        $authResponse = $this->actingAs($user)->get(route('passport.authorizations.authorize', [
            'client_id' => $client->getKey(),
            'redirect_uri' => 'https://app.example.com/cb',
            'response_type' => 'code',
            'scope' => 'openid',
        ]));
        parse_str((string) parse_url((string) $authResponse->headers->get('Location'), PHP_URL_QUERY), $params);

        return $this->post('/oauth/token', [
            'grant_type' => 'authorization_code',
            'client_id' => (string) $client->getKey(),
            'client_secret' => $client->plainSecret,
            'redirect_uri' => 'https://app.example.com/cb',
            'code' => $params['code'],
        ])->json('id_token');
    }

    private function bindHintedSessionToBrowser(): string
    {
        // Test requests start a fresh session each time, so pin the hinted session to a known browser session.
        $browserSession = Str::random(40);
        OidcSession::query()->sole()->update(['laravel_session_id' => $browserSession]);

        return $browserSession;
    }

    private function endWebSession(): void
    {
        $this->app['session']->flush();
        $this->app['auth']->guard()->forgetUser();
    }
}
