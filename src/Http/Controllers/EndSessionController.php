<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Http\Controllers;

use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Contracts\Container\Container;
use Illuminate\Contracts\Events\Dispatcher;
use Laravel\Passport\Client;
use Laravel\Passport\Contracts\OAuthenticatable;
use Mindtwo\LaravelIdentity\Contracts\LogoutEventListener;
use Mindtwo\LaravelIdentity\Contracts\SessionIdResolver;
use Mindtwo\LaravelIdentity\Contracts\SubjectIdentifierResolver;
use Mindtwo\LaravelIdentity\Events\UserLoggedOut;
use Mindtwo\LaravelIdentity\Exceptions\InvalidRpLogoutRequest;
use Mindtwo\LaravelIdentity\Http\Requests\EndSessionRequest;
use Mindtwo\LaravelIdentity\Http\Responses\ViewResponse;
use Mindtwo\LaravelIdentity\Identity;
use Mindtwo\LaravelIdentity\Logout\FrontChannelOrchestrator;
use Mindtwo\LaravelIdentity\Logout\LogoutRequest;
use Mindtwo\LaravelIdentity\Logout\RpInitiatedLogoutValidator;
use Mindtwo\LaravelIdentity\Oidc\UserProvider;
use Mindtwo\LaravelIdentity\Session\OidcSession;
use Symfony\Component\HttpFoundation\Response;

/**
 * RP-Initiated Logout endpoint.
 *
 * @see https://openid.net/specs/openid-connect-rpinitiated-1_0.html
 */
class EndSessionController
{
    public function __construct(
        private readonly RpInitiatedLogoutValidator $validator,
        private readonly FrontChannelOrchestrator $orchestrator,
        private readonly SessionIdResolver $sidResolver,
        private readonly SubjectIdentifierResolver $subjectResolver,
        private readonly UserProvider $userProvider,
        private readonly Container $container,
        private readonly Dispatcher $events,
        private readonly StatefulGuard $guard,
    ) {}

    public function show(EndSessionRequest $request): Response
    {
        $user = $this->guard->user();

        if (! $user instanceof OAuthenticatable || ! $this->userProvider->acceptsUser($user)) {
            return $this->redirectWithoutSession($request);
        }

        $logout = $this->hasRpContext($request) ? $this->validatedRequest($request) : null;

        if ($logout instanceof LogoutRequest) {
            $this->assertSubjectMatchesUser($user, $logout);

            // A first-party hint naming this user's active session in this browser is the RP's own
            // logout, so it needs no confirmation (RP-Initiated Logout §2).
            $hinted = $this->userFromHint($logout);
            $ownSession = $hinted instanceof OAuthenticatable
                && (string) $hinted->getAuthIdentifier() === (string) $user->getAuthIdentifier()
                && $this->belongsToThisBrowser((string) $logout->sid, $request);

            if ($ownSession) {
                return $this->endSession(
                    $request,
                    $user,
                    $logout->client,
                    $logout->postLogoutRedirectUri,
                    $logout->state,
                );
            }
        }

        return $this->confirmationScreen($request, $logout);
    }

    /**
     * POST: the logout is already confirmed, so always proceed.
     */
    public function logout(EndSessionRequest $request): Response
    {
        $user = $this->guard->user();

        if (! $user instanceof OAuthenticatable || ! $this->userProvider->acceptsUser($user)) {
            return $this->redirectWithoutSession($request);
        }

        if (! $this->hasRpContext($request)) {
            return $this->endSession($request, $user, client: null, redirectUri: null, state: null);
        }

        $logout = $this->validatedRequest($request);
        $this->assertSubjectMatchesUser($user, $logout);

        return $this->endSession($request, $user, $logout->client, $logout->postLogoutRedirectUri, $logout->state);
    }

    private function hasRpContext(EndSessionRequest $request): bool
    {
        return $request->filled('id_token_hint') || $request->filled('client_id');
    }

    /**
     * Validate the RP logout request, aborting with 400 when it is malformed or the
     * post_logout_redirect_uri is not registered for the client.
     */
    private function validatedRequest(EndSessionRequest $request): LogoutRequest
    {
        try {
            $logout = $this->validator->validate(
                $request->input('id_token_hint'),
                $request->input('post_logout_redirect_uri'),
                $request->input('state'),
                $request->input('client_id'),
            );
        } catch (InvalidRpLogoutRequest) {
            abort(400, 'Invalid logout request.');
        }

        abort_unless($this->userProvider->acceptsClient($logout->client), 400, 'Invalid logout request.');

        return $logout;
    }

    /**
     * The id_token_hint subject is client-specific (e.g. pairwise), so compare it
     * through the same resolver used at issuance rather than the raw identifier. A
     * client_id-only request carries no subject and is skipped.
     */
    private function assertSubjectMatchesUser(OAuthenticatable $user, LogoutRequest $logout): void
    {
        if ($logout->subject === '') {
            return;
        }

        if (! $this->userProvider->allowsLegacyIdentity()) {
            $userId = $logout->sid !== null
                ? $this->sidResolver->findActiveSessionUserId($logout->sid, $logout->client)
                : null;
            abort_unless(
                $userId !== null && (string) $userId === (string) $user->getAuthIdentifier(),
                403,
                'The id_token_hint does not identify an active session for the current user.',
            );
        }

        $expected = $this->subjectResolver->resolve($user, $logout->client);

        if (! hash_equals($expected, $logout->subject)) {
            abort(403, 'The id_token_hint subject does not match the current user.');
        }
    }

    private function confirmationScreen(EndSessionRequest $request, ?LogoutRequest $logout): Response
    {
        $view = ($logout instanceof LogoutRequest ? Identity::$endSessionView : null) ?? 'identity::logout-confirm';

        return new ViewResponse($view, [
            'client' => $logout?->client,
            'request' => $logout,
            'state' => $logout?->state,
        ])->toResponse($request);
    }

    /**
     * Terminate the OP session: notify listeners, propagate front-channel logout to
     * the user's other RPs, tear down the session, then redirect — or render the
     * front-channel iframe page first when there are RPs to notify.
     */
    private function endSession(
        EndSessionRequest $request,
        OAuthenticatable $user,
        ?Client $client,
        ?string $redirectUri,
        ?string $state,
    ): Response {
        $event = new UserLoggedOut($user, $client);

        // Synchronous listeners run first (e.g. token revocation that must complete
        // before the redirect); fire-and-forget work can listen to the dispatched event.
        foreach ($this->container->tagged('identity.logout_listeners') as $listener) {
            // @var LogoutEventListener $listener
            $listener->handle($event);
        }

        $this->events->dispatch($event);

        // Capture iframe URLs BEFORE revoking sessions, otherwise the sids are gone.
        // Front-channel propagation applies to RP-initiated logout; a plain local
        // logout (no client) does not notify other RPs.
        $iframeUrls = $client instanceof Client ? $this->orchestrator->buildIframeUrls($user) : [];

        $this->sidResolver->invalidate($user);

        // Invalidating the session alone leaves a remember-me cookie intact, which
        // would silently re-authenticate the user on the RP's next authorize request.
        $this->guard->logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        $target = $this->finalRedirectUrl($redirectUri, $state) ?? '/';

        return $iframeUrls === []
            ? redirect($target)
            : $this->frontChannelPage($request, $iframeUrls, $target);
    }

    /**
     * Render the front-channel logout page that loads each RP's logout iframe and
     * then continues to $redirectUri. Apps may supply their own wrapper view via
     * Identity::frontChannelLogoutLayout().
     *
     * @param list<string> $iframeUrls
     */
    private function frontChannelPage(EndSessionRequest $request, array $iframeUrls, string $redirectUri): Response
    {
        $view = Identity::$frontChannelLogoutLayout ?? 'identity::front-channel-logout';

        return new ViewResponse($view, [
            'iframeUrls' => $iframeUrls,
            'redirectUri' => $redirectUri,
        ])->toResponse($request);
    }

    /**
     * No web session: it usually expires long before the refresh tokens, so end the
     * user's sessions through the id_token_hint. Without a usable hint, only honor a
     * validated post_logout_redirect_uri so the RP can complete its flow, otherwise
     * land on home.
     */
    private function redirectWithoutSession(EndSessionRequest $request): Response
    {
        if (! $this->hasRpContext($request)) {
            return redirect('/');
        }

        $logout = $this->validatedRequest($request);
        $user = $this->userFromHint($logout);

        if ($user instanceof OAuthenticatable) {
            return $this->endSession($request, $user, $logout->client, $logout->postLogoutRedirectUri, $logout->state);
        }

        return redirect($this->finalRedirectUrl($logout->postLogoutRedirectUri, $logout->state) ?? '/');
    }

    /**
     * The user whose session the id_token_hint names. Only for first-party clients,
     * because others need the End-User's confirmation, and only while that session is
     * active, so a hint from an old URL or log can't end later sessions.
     */
    private function userFromHint(LogoutRequest $logout): ?OAuthenticatable
    {
        if ($logout->sid === null || ! Identity::clientIsFirstParty($logout->client)) {
            return null;
        }

        $userId = $this->sidResolver->findActiveSessionUserId($logout->sid, $logout->client);

        return $userId !== null ? $this->userProvider->findById($userId) : null;
    }

    /**
     * A hint from another device must not end this browser's session unconfirmed. Custom session ID
     * resolvers that do not use this table fall back to the confirmation screen.
     */
    private function belongsToThisBrowser(string $sid, EndSessionRequest $request): bool
    {
        return OidcSession::query()
            ->whereKey($sid)
            ->where('laravel_session_id', $request->session()->getId())
            ->exists();
    }

    private function finalRedirectUrl(?string $uri, ?string $state): ?string
    {
        if ($uri === null) {
            return null;
        }

        if ($state !== null) {
            $separator = str_contains($uri, '?') ? '&' : '?';
            $uri .= $separator.'state='.urlencode($state);
        }

        return $uri;
    }
}
