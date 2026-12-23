<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Tests\Feature;

use Mindtwo\LaravelIdentity\Tests\TestCase;
use PHPUnit\Framework\Attributes\TestWith;

final class DiscoveryEndpointTest extends TestCase
{
    public function test_returns_required_openid_connect_fields(): void
    {
        $response = $this->getJson('/.well-known/openid-configuration');

        $response->assertOk();
        $response->assertJsonStructure([
            'issuer',
            'authorization_endpoint',
            'token_endpoint',
            'userinfo_endpoint',
            'jwks_uri',
            'response_types_supported',
            'subject_types_supported',
            'id_token_signing_alg_values_supported',
        ]);
    }

    public function test_issuer_matches_app_url(): void
    {
        config(['app.url' => 'https://app.example.test', 'identity.issuer' => null]);
        $response = $this->getJson('/.well-known/openid-configuration');

        $response->assertJsonPath('issuer', 'https://app.example.test');
        $response->assertJsonPath('token_endpoint', 'https://app.example.test/protocol/token');
    }

    #[TestWith([0])]
    #[TestWith([3_600])]
    public function test_discovery_uses_the_configured_origin_for_each_endpoint(int $ttl): void
    {
        $origin = 'https://login.example.test:8443';
        $issuer = $origin.'/issuer';
        config(['identity.issuer' => $issuer, 'identity.discovery_cache_ttl' => $ttl]);

        foreach (['http://identity.internal', 'https://preview.example.test'] as $requestOrigin) {
            $this->getJson($requestOrigin.'/.well-known/openid-configuration')
                ->assertOk()
                ->assertJson([
                    'issuer' => $issuer,
                    'authorization_endpoint' => $origin.'/protocol/authorize',
                    'token_endpoint' => $origin.'/protocol/token',
                    'userinfo_endpoint' => $origin.'/oauth/userinfo',
                    'jwks_uri' => $origin.'/.well-known/jwks.json',
                    'end_session_endpoint' => $origin.'/oauth/logout',
                    'introspection_endpoint' => $origin.'/oauth/introspect',
                ]);
        }
    }

    public function test_discovery_caches_documents_separately_for_each_issuer(): void
    {
        config(['identity.discovery_cache_ttl' => 3_600]);

        foreach (['/first', '/second', '/first'] as $path) {
            $issuer = 'https://login.example.test'.$path;
            config(['identity.issuer' => $issuer]);

            $this->getJson('/.well-known/openid-configuration')
                ->assertOk()
                ->assertJsonPath('issuer', $issuer)
                ->assertJsonPath('token_endpoint', 'https://login.example.test/protocol/token');
        }
    }

    public function test_response_types_supported_contains_code(): void
    {
        $response = $this->getJson('/.well-known/openid-configuration');

        $this->assertContains('code', $response->json('response_types_supported'));
    }

    public function test_frontchannel_logout_is_advertised(): void
    {
        $response = $this->getJson('/.well-known/openid-configuration');

        $response->assertJsonPath('frontchannel_logout_supported', true);
    }

    public function test_token_endpoint_auth_methods_include_public_clients(): void
    {
        $methods = $this->getJson('/.well-known/openid-configuration')
            ->json('token_endpoint_auth_methods_supported');

        // Confidential (secret) and public (PKCE / none) clients are both supported.
        $this->assertContains('client_secret_basic', $methods);
        $this->assertContains('client_secret_post', $methods);
        $this->assertContains('none', $methods);
    }

    public function test_unsupported_parameters_are_advertised_as_false(): void
    {
        $response = $this->getJson('/.well-known/openid-configuration');

        // These must be present and explicitly false — they default to true per
        // Discovery 1.0, so omitting them would wrongly imply support.
        $response->assertJsonPath('request_parameter_supported', false);
        $response->assertJsonPath('request_uri_parameter_supported', false);
        $response->assertJsonPath('claims_parameter_supported', false);
    }

    protected function defineDatabaseMigrations(): void
    {
        parent::defineDatabaseMigrations();
        $this->artisan('passport:keys', ['--force' => true])->run();
    }

    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);
        $app['config']->set('passport.path', 'protocol');
    }
}
