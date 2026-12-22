<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Http\Controllers;

use Illuminate\Http\Request;
use Laravel\Passport\Http\Controllers\DenyAuthorizationController as PassportDenyAuthorizationController;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;

class DenyAuthorizationController extends PassportDenyAuthorizationController
{
    protected function getAuthRequestFromSession(Request $request): AuthorizationRequestInterface
    {
        $request->session()->forget('identity.oidc_auth');

        return parent::getAuthRequestFromSession($request);
    }
}
