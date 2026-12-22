<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Confirm sign-out</title>
</head>
<body>
<main>
    <h1>Confirm sign-out</h1>
    <form method="POST" action="{{ route('identity.end_session.confirm') }}">
        @csrf
        @if ($request !== null)
            <input type="hidden" name="client_id" value="{{ $client->getKey() }}">
            @if (request()->filled('id_token_hint'))
                <input type="hidden" name="id_token_hint" value="{{ request()->input('id_token_hint') }}">
            @endif
            @if ($request->postLogoutRedirectUri !== null)
                <input type="hidden" name="post_logout_redirect_uri" value="{{ $request->postLogoutRedirectUri }}">
            @endif
            @if ($state !== null)
                <input type="hidden" name="state" value="{{ $state }}">
            @endif
        @endif
        <button type="submit">Sign out</button>
    </form>
</main>
</body>
</html>
