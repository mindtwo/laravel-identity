<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Http\Controllers;

use DateTimeImmutable;
use DateTimeInterface;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;
use Laravel\Passport\Bridge\User;
use Laravel\Passport\Client;
use Laravel\Passport\ClientRepository;
use Laravel\Passport\Contracts\AuthorizationViewResponse;
use Laravel\Passport\Contracts\OAuthenticatable;
use Laravel\Passport\Exceptions\OAuthServerException;
use Laravel\Passport\Http\Controllers\AuthorizationController as PassportAuthorizationController;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\Exception\OAuthServerException as LeagueException;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use Mindtwo\LaravelIdentity\Contracts\SessionIdResolver;
use Mindtwo\LaravelIdentity\Events\AuthorizationRequestValidated;
use Mindtwo\LaravelIdentity\Oidc\AuthRequestContext;
use Mindtwo\LaravelIdentity\Oidc\UserProvider;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Symfony\Component\HttpFoundation\Response;

class AuthorizationController extends PassportAuthorizationController
{
    public function __construct(
        AuthorizationServer $server,
        StatefulGuard $guard,
        ClientRepository $clients,
        private readonly SessionIdResolver $sidResolver,
        private readonly Dispatcher $events,
        private readonly UserProvider $userProvider,
    ) {
        parent::__construct($server, $guard, $clients);
    }

    public function authorize(
        ServerRequestInterface $psrRequest,
        Request $request,
        ResponseInterface $psrResponse,
        AuthorizationViewResponse $viewResponse,
    ): AuthorizationViewResponse|Response {
        $authRequest = $this->withErrorHandling(
            fn (): AuthorizationRequestInterface => $this->server->validateAuthorizationRequest($psrRequest),
            ($psrRequest->getQueryParams()['response_type'] ?? null) === 'token',
        );

        $prompt = $request->string('prompt')->explode(' ')->map(trim(...));
        $silent = $prompt->contains('none');
        $user = $this->guard->user();

        if ($user === null) {
            if ($silent) {
                throw OAuthServerException::loginRequired($authRequest);
            }

            $this->promptForLogin($request);
        }

        $client = $this->clients->findActive($authRequest->getClient()->getIdentifier());

        if (! $client instanceof Client) {
            throw new OAuthServerException(LeagueException::invalidClient($psrRequest));
        }

        $scopes = $this->parseScopes($authRequest);
        $openid = in_array('openid', array_column($scopes, 'id'), strict: true);

        if ($openid && (! $user instanceof OAuthenticatable
            || ! $this->userProvider->acceptsUser($user)
            || ! $this->userProvider->acceptsClient($client))) {
            throw new OAuthServerException(LeagueException::invalidClient($psrRequest));
        }

        $context = $user instanceof OAuthenticatable
            ? AuthRequestContext::fromRequest($request, $this->resolveAuthTime($user))
            : null;
        $promptedForLogin = $request->session()->get('promptedForLogin', false);
        $stale = $context instanceof AuthRequestContext
            && $this->mustReauthenticate($this->effectiveMaxAge($context, $client), $context->authTime);

        // A leftover promptedForLogin flag must not let silent requests skip max_age.
        if ($silent && $stale) {
            throw OAuthServerException::loginRequired($authRequest);
        }

        if (! $silent && ! $promptedForLogin && ($prompt->contains('login') || $stale)) {
            $this->guard->logout();
            $request->session()->invalidate();
            $request->session()->regenerateToken();
            $this->promptForLogin($request);
        }

        if (! $silent) {
            $request->session()->forget('promptedForLogin');
        }

        if ($user instanceof OAuthenticatable && $context instanceof AuthRequestContext) {
            $this->events->dispatch(new AuthorizationRequestValidated($user, $client, $context));
        }

        $authRequest->setUser(new User((string) $user->getAuthIdentifier()));
        $skipConsent = ($silent || $prompt->doesntContain('consent'))
            && ($client->skipsAuthorization($user, $scopes) || $this->hasGrantedScopes($user, $client, $scopes));

        if ($silent && ! $skipConsent) {
            throw OAuthServerException::consentRequired($authRequest);
        }

        $oidcContext = null;

        if ($user instanceof OAuthenticatable && $context instanceof AuthRequestContext) {
            $oidcContext = [
                'nonce' => $context->nonce,
                'auth_time' => $context->authTime->getTimestamp(),
                'sid' => $openid ? $this->sidResolver->forCurrentRequest($user, $client, $context->authTime) : null,
                'provider' => $openid ? $this->userProvider->name() : null,
            ];
        }

        if ($skipConsent) {
            $request->attributes->set('identity.oidc_auth', $oidcContext);

            return $this->approveRequest($authRequest, $psrResponse);
        }

        $authToken = Str::random();
        $request->session()->put([
            'authToken' => $authToken,
            'authRequest' => serialize($authRequest),
            'identity.oidc_auth' => [
                'auth_token' => $authToken,
                'context' => $oidcContext,
            ],
        ]);

        return $viewResponse->withParameters([
            'client' => $client,
            'user' => $user,
            'scopes' => $scopes,
            'request' => $request,
            'authToken' => $authToken,
        ]);
    }

    protected function hasGrantedScopes(Authenticatable $user, Client $client, array $scopes): bool
    {
        $scopeIds = array_column($scopes, 'id');

        if (! in_array('openid', $scopeIds, strict: true)) {
            return parent::hasGrantedScopes($user, $client, $scopes);
        }

        $tokens = $client->tokens()->getQuery()
            ->where('user_id', $user->getAuthIdentifier())
            ->where('revoked', false)
            ->where('expires_at', '>', Date::now());
        $this->userProvider->constrainRecords($tokens);

        return collect($scopeIds)->diff($tokens->pluck('scopes')->flatten())->isEmpty();
    }

    private function effectiveMaxAge(AuthRequestContext $context, Client $client): ?int
    {
        if ($context->maxAge !== null) {
            return $context->maxAge;
        }

        if (method_exists($client, 'getDefaultMaxAge')) {
            return $client->getDefaultMaxAge();
        }

        return null;
    }

    private function mustReauthenticate(?int $maxAge, DateTimeImmutable $authTime): bool
    {
        if ($maxAge === null) {
            return false;
        }

        $elapsed = new DateTimeImmutable()->getTimestamp() - $authTime->getTimestamp();

        return $elapsed > $maxAge;
    }

    private function resolveAuthTime(OAuthenticatable $user): DateTimeImmutable
    {
        if (method_exists($user, 'getAuthTime')) {
            $authTime = $user->getAuthTime();

            if ($authTime instanceof DateTimeInterface) {
                return DateTimeImmutable::createFromInterface($authTime);
            }

            if (is_int($authTime)) {
                return new DateTimeImmutable()->setTimestamp($authTime);
            }
        }

        return new DateTimeImmutable;
    }
}
