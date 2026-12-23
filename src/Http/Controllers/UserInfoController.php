<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Laravel\Passport\AccessToken;
use Laravel\Passport\Contracts\OAuthenticatable;
use Laravel\Passport\Passport;
use Mindtwo\LaravelIdentity\Contracts\SubjectIdentifierResolver;
use Mindtwo\LaravelIdentity\Oidc\ClaimAggregator;
use Mindtwo\LaravelIdentity\Oidc\UserProvider;

class UserInfoController
{
    public function __construct(
        private readonly ClaimAggregator $claimAggregator,
        private readonly SubjectIdentifierResolver $subjectResolver,
        private readonly UserProvider $userProvider,
    ) {}

    public function show(Request $request): JsonResponse
    {
        $user = $request->user();
        abort_unless(
            $user instanceof OAuthenticatable
            && config('auth.guards.api.provider') === $this->userProvider->name()
            && $this->userProvider->acceptsUser($user),
            403,
        );

        $token = $user->token();
        $scopes = $token instanceof AccessToken ? $token->oauth_scopes : [];
        $clientId = $token instanceof AccessToken ? $token->oauth_client_id : null;

        $client = $clientId !== null ? Passport::clientModel()::query()->find($clientId) : null;
        abort_unless(
            ($clientId === null || ($client !== null && $this->userProvider->acceptsClient($client)))
            && $this->userProvider->acceptsProvider($token instanceof AccessToken ? $token->oidc_provider : null),
            403,
        );

        $subject = $client !== null
            ? $this->subjectResolver->resolve($user, $client)
            : (string) $user->getAuthIdentifier();

        $claims = $this->claimAggregator->aggregate($user, $scopes);
        $claims['sub'] = $subject;

        return response()->json($claims)
            ->header('Cache-Control', 'no-store');
    }
}
