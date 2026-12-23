<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use Symfony\Component\HttpFoundation\Response;

/**
 * Authenticates the calling client via client_secret_basic or client_secret_post.
 * Attaches the resolved client as 'identity_client' on the request.
 */
class AuthenticateClient
{
    public function handle(Request $request, Closure $next): Response
    {
        $client = $this->resolveClient($request);

        if (! $client instanceof Client) {
            return response()->json(
                [
                    'error' => 'invalid_client',
                    'error_description' => 'Client authentication failed.',
                ],
                401,
                ['WWW-Authenticate' => 'Basic realm="identity"'],
            );
        }

        $request->attributes->set('identity_client', $client);

        return $next($request);
    }

    private function resolveClient(Request $request): ?Client
    {
        $header = $request->header('Authorization');

        if (is_string($header) && str_starts_with($header, 'Basic ')) {
            $decoded = base64_decode(mb_substr($header, 6), true);

            if ($decoded === false) {
                return null;
            }

            [$clientId, $clientSecret] = explode(':', $decoded, 2) + [1 => null];

            return $this->validateClient($clientId, $clientSecret);
        }

        return $this->validateClient($request->input('client_id'), $request->input('client_secret'));
    }

    private function validateClient(mixed $clientId, mixed $secret): ?Client
    {
        if (! is_string($clientId) || $clientId === '' || ! is_string($secret) || $secret === '') {
            return null;
        }

        $model = Passport::client();

        if (! $this->isValidClientId($model, $clientId)) {
            return null;
        }

        $client = $model->newQuery()->find($clientId);

        if ($client === null || $client->revoked) {
            return null;
        }

        if (! Hash::check($secret, $client->secret)) {
            return null;
        }

        return $client;
    }

    private function isValidClientId(Client $model, string $clientId): bool
    {
        if (in_array($model->getKeyName(), $model->uniqueIds(), true)) {
            // Use Passport's model validation while keeping the lookup limited to persisted clients.
            return (fn (): bool => $this->isValidUniqueId($clientId))->call($model);
        }

        if (in_array($model->getKeyType(), ['int', 'integer'], true)) {
            return filter_var($clientId, FILTER_VALIDATE_INT) !== false;
        }

        return true;
    }
}
