<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Logout;

use Laravel\Passport\Client;

readonly class LogoutRequest
{
    public function __construct(
        public Client $client,
        public string $subject,
        public ?string $postLogoutRedirectUri,
        public ?string $state,
        /** The `sid` of the verified id_token_hint, or null when there is none. */
        public ?string $sid = null,
    ) {}
}
