<?php declare(strict_types=1);

namespace Mindtwo\LaravelIdentity\Session;

use Carbon\Carbon;
use Illuminate\Database\Eloquent\Concerns\HasUuids;
use Illuminate\Database\Eloquent\Model;

/**
 * @property Carbon|null $auth_time
 * @property string $client_id
 * @property Carbon $created_at
 * @property string $id The `sid` claim value.
 * @property string $laravel_session_id
 * @property Carbon $last_seen_at
 * @property string|null $oidc_provider
 * @property Carbon|null $revoked_at
 * @property string|int $user_id
 */
class OidcSession extends Model
{
    use HasUuids;
    public $timestamps = false;
    protected $table = 'oidc_sessions';
    protected $fillable = [
        'user_id',
        'client_id',
        'laravel_session_id',
        'auth_time',
        'created_at',
        'last_seen_at',
        'revoked_at',
        'oidc_provider',
    ];
    protected $casts = [
        'auth_time' => 'datetime',
        'created_at' => 'datetime',
        'last_seen_at' => 'datetime',
        'revoked_at' => 'datetime',
    ];

    public function getConnectionName(): ?string
    {
        // Refresh tokens reference these rows, so keep them on Passport's connection.
        return parent::getConnectionName() ?? config('passport.connection');
    }
}
