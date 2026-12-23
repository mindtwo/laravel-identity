<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Tests\Feature;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\Token\Plain;
use Mindtwo\LaravelIdentity\Tests\Fixtures\TestClient;
use Mindtwo\LaravelIdentity\Tests\Fixtures\TestUser;
use Mindtwo\LaravelIdentity\Tests\TestCase;

final class BrowserAuthenticationTimeTest extends TestCase
{
    private const string REDIRECT_URI = 'https://app.example.com/callback';

    public function test_a_login_in_one_browser_does_not_make_another_session_fresh(): void
    {
        $client = $this->createClient();
        $user = $this->createUser();
        $this->travelTo('2026-01-02 10:00:00');
        $laptop = $this->login($user)->getCookie(config('session.cookie'))->getValue();

        $this->travel(20)->minutes();
        $this->useBrowser();
        $phone = $this->login($user)->getCookie(config('session.cookie'))->getValue();
        $this->assertNotSame($laptop, $phone);
        $url = $this->authorizeUrl($client, [
            'max_age' => 300,
            'prompt' => 'none',
        ]);

        $this->useBrowser($phone);
        $this->assertStringContainsString('code=', $this->get($url)->assertRedirect()->headers->get('Location'));

        $this->useBrowser($laptop);
        $stale = $this->get($url)->assertRedirect();
        $this->assertStringStartsWith(self::REDIRECT_URI.'?error=login_required', $stale->headers->get('Location'));
        $this->assertAuthenticatedAs($user);
    }

    public function test_remember_me_restores_login_without_proving_authentication_time(): void
    {
        $client = $this->createClient();
        $user = $this->createUser();
        $recaller = Auth::guard('web')->getRecallerName();
        $login = $this->login($user, remember: true);
        $session = $login->getCookie(config('session.cookie'))->getValue();
        $rememberCookie = $login->getCookie($recaller)->getValue();

        $this->useBrowser($session);
        $freshUrl = $this->authorizeUrl($client, [
            'max_age' => 300,
            'prompt' => 'none',
        ]);
        $fresh = $this->get($freshUrl)->assertRedirect();
        $this->assertStringContainsString('code=', $fresh->headers->get('Location'));

        $this->useBrowser();
        $this->withCookie($recaller, $rememberCookie);
        $restored = $this->get($this->authorizeUrl($client, ['nonce' => 'remembered']))->assertRedirect();
        $this->assertAuthenticatedAs($user);
        $this->assertTrue(Auth::guard('web')->viaRemember());
        $rememberedSession = $restored->getCookie(config('session.cookie'))->getValue();

        $this->useBrowser($rememberedSession);
        $silent = $this->get($freshUrl)->assertRedirect();
        $this->assertStringStartsWith(self::REDIRECT_URI.'?error=login_required', $silent->headers->get('Location'));

        $tokens = $this->exchange($client, $restored);
        $token = new Parser(new JoseEncoder)->parse($tokens->json('id_token'));
        $this->assertInstanceOf(Plain::class, $token);
        $this->assertFalse($token->claims()->has('auth_time'));
        $this->assertSame('remembered', $token->claims()->get('nonce'));
        $this->assertNotEmpty($token->claims()->get('sid'));

        $refresh = $this->postJson('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => (string) $client->getKey(),
            'client_secret' => $client->plainSecret,
            'refresh_token' => $tokens->json('refresh_token'),
        ])->assertOk();
        $refreshed = new Parser(new JoseEncoder)->parse($refresh->json('id_token'));
        $this->assertInstanceOf(Plain::class, $refreshed);
        $this->assertFalse($refreshed->claims()->has('auth_time'));
        $this->assertSame($token->claims()->get('sid'), $refreshed->claims()->get('sid'));

        $this->useBrowser($rememberedSession);
        $this->get($this->authorizeUrl($client, ['max_age' => 300]))->assertRedirect('/login');
        $this->assertGuest();
    }

    public function test_max_age_zero_resumes_the_request_after_a_successful_login(): void
    {
        $client = $this->createClient();
        $user = $this->createUser();
        $session = $this->login($user)->getCookie(config('session.cookie'))->getValue();
        $url = $this->authorizeUrl($client, ['max_age' => 0]);

        $this->useBrowser($session);
        $prompt = $this->get($url)->assertRedirect('/login');
        $this->assertGuest();

        $this->travel(1)->seconds();
        $this->useBrowser($prompt->getCookie(config('session.cookie'))->getValue());
        $reauthenticated = $this->login($user)->getCookie(config('session.cookie'))->getValue();

        $this->useBrowser($reauthenticated);
        $tokens = $this->exchange($client, $this->get($url)->assertRedirect());
        $token = new Parser(new JoseEncoder)->parse($tokens->json('id_token'));
        $this->assertInstanceOf(Plain::class, $token);
        $this->assertSame(now()->getTimestamp(), $token->claims()->get('auth_time'));
    }

    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);
        Passport::useClientModel(TestClient::class);
        Passport::authorizationView('passport::authorize');
        $app['config']->set('session.driver', 'array');
    }

    protected function defineDatabaseMigrations(): void
    {
        parent::defineDatabaseMigrations();
        $this->artisan('passport:keys', ['--force' => true])->run();

        Route::middleware('web')->get('/login', fn (): string => 'login')->name('login');
        Route::middleware('web')->post('/login', function (Request $request) {
            abort_unless(
                Auth::guard('web')->attempt($request->only('email', 'password'), $request->boolean('remember')),
                401,
            );

            return response()->noContent();
        });
    }

    private function useBrowser(?string $session = null): void
    {
        session()->flush();
        Auth::forgetGuards();
        Route::getRoutes()->getByName('passport.authorizations.authorize')->flushController();
        $this->defaultCookies = [];

        if ($session !== null) {
            $this->withCookie(config('session.cookie'), $session);
        }
    }

    private function login(TestUser $user, bool $remember = false): TestResponse
    {
        return $this->post('/login', [
            'email' => $user->email,
            'password' => 'secret',
            'remember' => $remember,
        ])->assertNoContent();
    }

    private function createUser(): TestUser
    {
        return TestUser::query()->create([
            'name' => 'Test',
            'email' => 'test@example.com',
            'password' => bcrypt('secret'),
        ]);
    }

    private function createClient(): Client
    {
        return Client::factory()->create(['redirect_uris' => [self::REDIRECT_URI], 'first_party' => true]);
    }

    private function authorizeUrl(Client $client, array $parameters): string
    {
        return route('passport.authorizations.authorize', [
            'client_id' => $client->getKey(),
            'redirect_uri' => self::REDIRECT_URI,
            'response_type' => 'code',
            'scope' => 'openid',
            ...$parameters,
        ]);
    }

    private function exchange(Client $client, TestResponse $authorization): TestResponse
    {
        parse_str((string) parse_url($authorization->headers->get('Location'), PHP_URL_QUERY), $parameters);
        $this->assertArrayHasKey('code', $parameters);

        return $this->postJson('/oauth/token', [
            'grant_type' => 'authorization_code',
            'client_id' => (string) $client->getKey(),
            'client_secret' => $client->plainSecret,
            'redirect_uri' => self::REDIRECT_URI,
            'code' => $parameters['code'],
        ])->assertOk();
    }
}
