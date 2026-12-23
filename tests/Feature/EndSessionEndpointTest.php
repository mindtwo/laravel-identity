<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Tests\Feature;

use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use Mindtwo\LaravelIdentity\Events\UserLoggedOut;
use Mindtwo\LaravelIdentity\Session\OidcSession;
use Mindtwo\LaravelIdentity\Tests\Fixtures\TestClient;
use Mindtwo\LaravelIdentity\Tests\Fixtures\TestUser;
use Mindtwo\LaravelIdentity\Tests\TestCase;
use PHPUnit\Framework\Attributes\TestWith;

final class EndSessionEndpointTest extends TestCase
{
    public function test_logout_without_session_is_reachable_and_not_forced_to_login(): void
    {
        // No 'auth' middleware should intercept; with no hint we land on home.
        $response = $this->get(route('identity.end_session'));

        $response->assertRedirect('/');
    }

    #[TestWith([false])]
    #[TestWith([true])]
    public function test_signed_in_logout_requires_confirmation_and_a_csrf_token(bool $firstParty): void
    {
        Event::fake([UserLoggedOut::class]);
        $client = Client::factory()->create(['first_party' => true]);
        $user = TestUser::query()->create([
            'name' => 'Test',
            'email' => 'test@example.com',
            'password' => bcrypt('secret'),
        ]);
        $session = OidcSession::query()->create([
            'user_id' => $user->getAuthIdentifier(),
            'client_id' => (string) $client->getKey(),
            'laravel_session_id' => 'sess-1',
            'created_at' => now(),
            'last_seen_at' => now(),
        ]);
        $parameters = $firstParty ? ['client_id' => (string) $client->getKey()] : [];

        $this->actingAs($user)->get(route('identity.end_session', $parameters))
            ->assertOk()
            ->assertSee('Confirm sign-out')
            ->assertSee('name="_token"', false);

        $this->assertAuthenticatedAs($user);
        $this->assertNull($session->refresh()->revoked_at);
        Event::assertNotDispatched(UserLoggedOut::class);

        $this->app->instance('env', 'production');

        try {
            $this->post(route('identity.end_session.confirm'), $parameters)->assertStatus(419);
            $this->assertAuthenticatedAs($user);
            $this->assertNull($session->refresh()->revoked_at);
            Event::assertNotDispatched(UserLoggedOut::class);

            $this->post(route('identity.end_session.confirm'), [
                ...$parameters,
                '_token' => session()->token(),
            ])->assertRedirect('/');
        } finally {
            $this->app->instance('env', 'testing');
        }

        $this->assertGuest();
        $this->assertNotNull($session->refresh()->revoked_at);
        Event::assertDispatchedOnce(UserLoggedOut::class);
    }

    #[TestWith([true, 'invalid-id'])]
    #[TestWith([false, '9223372036854775808'])]
    public function test_malformed_client_id_is_rejected_before_the_database_lookup(bool $uuid, string $id): void
    {
        $connection = DB::connection();
        $connection->enableQueryLog();
        $usesUuids = Passport::$clientUuids;
        Passport::$clientUuids = $uuid;

        try {
            $this->get(route('identity.end_session', ['client_id' => $id]))->assertBadRequest();
        } finally {
            Passport::$clientUuids = $usesUuids;
        }

        $queries = array_column($connection->getQueryLog(), 'query');
        $this->assertStringNotContainsString(Passport::client()->getTable(), implode("\n", $queries));
    }

    public function test_logout_without_session_honors_registered_post_logout_redirect_uri(): void
    {
        $client = Client::factory()->create([
            'redirect_uris' => ['https://app.example.com/cb'],
            'post_logout_redirect_uris' => ['https://app.example.com/bye'],
        ]);

        $response = $this->get(route('identity.end_session', [
            'client_id' => (string) $client->getKey(),
            'post_logout_redirect_uri' => 'https://app.example.com/bye',
            'state' => 'abc',
        ]));

        $response->assertRedirect();
        $location = (string) $response->headers->get('Location');
        $this->assertStringStartsWith('https://app.example.com/bye', $location);
        $this->assertStringContainsString('state=abc', $location);
    }

    public function test_logout_without_session_rejects_unregistered_post_logout_redirect_uri(): void
    {
        $client = Client::factory()->create([
            'redirect_uris' => ['https://app.example.com/cb'],
            'post_logout_redirect_uris' => ['https://app.example.com/bye'],
        ]);

        $response = $this->get(route('identity.end_session', [
            'client_id' => (string) $client->getKey(),
            'post_logout_redirect_uri' => 'https://evil.example.com/bye',
        ]));

        $response->assertStatus(400);
    }

    public function test_logout_clears_the_remember_me_cookie(): void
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
        $user->forceFill(['remember_token' => 'remember-me'])->save();

        $recaller = Auth::guard()->getRecallerName();

        // Authenticated by the recaller cookie alone, like a returning browser.
        $response = $this
            ->withCookie($recaller, $user->getAuthIdentifier().'|remember-me|'.$user->getAuthPassword())
            ->post(route('identity.end_session.confirm'), ['client_id' => (string) $client->getKey()]);

        $response->assertRedirect();
        $response->assertCookieExpired($recaller);
        $this->assertNotSame('remember-me', $user->fresh()?->remember_token);
    }

    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);
        Passport::useClientModel(TestClient::class);
    }
}
