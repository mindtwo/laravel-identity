<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Http\Controllers;

use Illuminate\Http\Request;
use Laravel\Passport\Exceptions\InvalidAuthTokenException;
use Laravel\Passport\Http\Controllers\ApproveAuthorizationController as PassportApproveAuthorizationController;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;

class ApproveAuthorizationController extends PassportApproveAuthorizationController
{
    protected function getAuthRequestFromSession(Request $request): AuthorizationRequestInterface
    {
        $pending = $request->session()->pull('identity.oidc_auth');
        $authRequest = parent::getAuthRequestFromSession($request);

        if (is_array($pending)) {
            if (($pending['auth_token'] ?? null) !== $request->input('auth_token')) {
                throw InvalidAuthTokenException::different();
            }

            $request->attributes->set('identity.oidc_auth', $pending['context'] ?? null);
        }

        return $authRequest;
    }
}
