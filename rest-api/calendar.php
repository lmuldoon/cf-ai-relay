<?php
/**
 * CO AI Relay — Calendar Sync endpoints
 *
 * GET    /wp-json/co-relay/v1/calendar/{provider}/start      — shows a confirmation page identifying the account, before OAuth.
 * GET    /wp-json/co-relay/v1/calendar/{provider}/start/confirm — actually redirects into the OAuth consent screen.
 * GET    /wp-json/co-relay/v1/calendar/{provider}/callback   — OAuth redirect target; stores tokens, bounces back to the install.
 * POST   /wp-json/co-relay/v1/calendar/busy                  — { relay_api_key, max_days_ahead } → { connected, busy[] }.
 * POST   /wp-json/co-relay/v1/calendar/events                — create an event on a connected calendar.
 * DELETE /wp-json/co-relay/v1/calendar/events/{external_id}  — cancel/remove that event.
 * POST   /wp-json/co-relay/v1/calendar/{provider}/disconnect — { relay_api_key } → removes the stored token.
 *
 * Google/Microsoft tokens never leave this server — every Client Octopus
 * install only ever holds its own relay_api_key, the same credential it
 * already uses for AI requests (rest-api/process.php). {provider} is always
 * 'google' or 'microsoft' — Apple/iCloud has no OAuth and talks directly
 * from each install to caldav.icloud.com, so it never touches this file.
 *
 * /start never redirects straight into the OAuth consent screen. Because
 * relay_api_key travels as a plain query param on a browser-navigable GET
 * link, a phishing link crafted with someone ELSE's key (attacker signs up
 * for their own free key, then sends a victim a "reconnect your calendar"
 * link built with it) could otherwise trick a victim into granting THEIR
 * Google Calendar to the attacker's Client Octopus account, with nothing
 * to stop it — the victim never sees whose account they're authorizing.
 * /start therefore shows an interstitial naming the account tied to the
 * key and requires a real click-through on a single-use, server-issued
 * token before /start/confirm performs the actual OAuth redirect.
 */

declare( strict_types=1 );

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

add_action( 'rest_api_init', static function (): void {
	register_rest_route( 'co-relay/v1', '/calendar/(?P<provider>google|microsoft)/start', [
		'methods'             => 'GET',
		'callback'            => 'co_relay_calendar_start',
		'permission_callback' => '__return_true',
	] );

	register_rest_route( 'co-relay/v1', '/calendar/(?P<provider>google|microsoft)/start/confirm', [
		'methods'             => 'GET',
		'callback'            => 'co_relay_calendar_start_confirm',
		'permission_callback' => '__return_true',
	] );

	register_rest_route( 'co-relay/v1', '/calendar/(?P<provider>google|microsoft)/callback', [
		'methods'             => 'GET',
		'callback'            => 'co_relay_calendar_callback',
		'permission_callback' => '__return_true',
	] );

	register_rest_route( 'co-relay/v1', '/calendar/busy', [
		'methods'             => 'POST',
		'callback'            => 'co_relay_calendar_busy',
		'permission_callback' => '__return_true',
	] );

	register_rest_route( 'co-relay/v1', '/calendar/events', [
		'methods'             => 'POST',
		'callback'            => 'co_relay_calendar_create_event',
		'permission_callback' => '__return_true',
	] );

	register_rest_route( 'co-relay/v1', '/calendar/events/(?P<external_id>.+)', [
		'methods'             => 'DELETE',
		'callback'            => 'co_relay_calendar_delete_event',
		'permission_callback' => '__return_true',
	] );

	register_rest_route( 'co-relay/v1', '/calendar/(?P<provider>google|microsoft)/disconnect', [
		'methods'             => 'POST',
		'callback'            => 'co_relay_calendar_disconnect',
		'permission_callback' => '__return_true',
	] );
} );

// ── Internals ────────────────────────────────────────────────────────────────

function co_relay_calendar_provider_class( string $provider ): string {
	return 'google' === $provider ? CO_Relay_Google_Calendar::class : CO_Relay_Microsoft_Calendar::class;
}

function co_relay_calendar_provider_configured( string $provider ): bool {
	return (bool) get_option( "co_relay_{$provider}_client_id", '' ) && (bool) get_option( "co_relay_{$provider}_client_secret", '' );
}

/**
 * Returns a valid (non-expired) access token for this key+provider,
 * transparently refreshing it first if it's near/past expiry.
 *
 * @return string|WP_Error
 */
function co_relay_calendar_valid_access_token( string $key_hash, string $provider ): string|WP_Error {
	$token = CO_Relay_DB::get_calendar_token( $key_hash, $provider );
	if ( ! $token ) {
		return new WP_Error( 'not_connected', 'This calendar is not connected.' );
	}

	// Refresh a little before actual expiry to avoid a request failing mid-flight.
	if ( strtotime( $token['expires_at'] ) > time() + 60 ) {
		return $token['access_token'];
	}

	$class     = co_relay_calendar_provider_class( $provider );
	$refreshed = $class::refresh( $token['refresh_token'] );
	if ( is_wp_error( $refreshed ) ) {
		return $refreshed;
	}

	if ( ! empty( $refreshed['refresh_token'] ) ) {
		// Microsoft rotates refresh tokens on every use; Google normally
		// doesn't return one on refresh, so this branch is Microsoft-only
		// in practice but harmless either way.
		CO_Relay_DB::upsert_calendar_token( $key_hash, $provider, $refreshed['access_token'], $refreshed['refresh_token'], $refreshed['expires_at'] );
	} else {
		CO_Relay_DB::update_calendar_access_token( $key_hash, $provider, $refreshed['access_token'], $refreshed['expires_at'] );
	}

	return $refreshed['access_token'];
}

function co_relay_calendar_error( int $status, string $code, string $message ): WP_REST_Response {
	return new WP_REST_Response( [ 'success' => false, 'code' => $code, 'message' => $message ], $status );
}

/**
 * Unlike rest-api/process.php's AI calls, these endpoints had no rate limit
 * at all — /busy in particular can trigger a real Google/Microsoft API call
 * (plus a token refresh), and every install shares the SAME Google/Microsoft
 * OAuth app, so a bug or bad actor hammering one key could burn into the
 * shared app's own provider-side rate limit for every other customer too.
 * Window is generous relative to the 15-min cron that's the normal caller.
 *
 * A plain get_transient()/set_transient() pair leaves a check-then-set gap
 * two near-simultaneous requests could both slip through — harmless for
 * what's a best-effort abuse guard, not a hard limit, but wp_cache_add() is
 * a genuinely atomic "claim if free" primitive on any site running a real
 * persistent object cache (Redis/Memcached), so we use it when available
 * and fall back to the same non-atomic behaviour as before otherwise.
 *
 * @return bool true = rate limited (block the request).
 */
function co_relay_calendar_rate_limited( string $key_hash, string $bucket, int $window_seconds ): bool {
	$transient_key = 'co_relay_cal_rl_' . $bucket . '_' . substr( $key_hash, 0, 32 );

	if ( wp_using_ext_object_cache() ) {
		return ! wp_cache_add( $transient_key, 1, 'co_relay_rate_limit', $window_seconds );
	}

	if ( get_transient( $transient_key ) ) {
		return true;
	}
	set_transient( $transient_key, 1, $window_seconds );
	return false;
}

// ── OAuth start ──────────────────────────────────────────────────────────────

function co_relay_calendar_start( WP_REST_Request $request ) {
	$provider   = (string) $request->get_param( 'provider' );
	$raw_key    = sanitize_text_field( (string) $request->get_param( 'relay_api_key' ) );
	$return_url = esc_url_raw( (string) $request->get_param( 'return_url' ) );

	if ( ! $raw_key || ! $return_url ) {
		return co_relay_calendar_error( 400, 'invalid_request', 'relay_api_key and return_url are required.' );
	}

	$key_data = CO_Relay_Auth::validate( $raw_key );
	if ( ! $key_data ) {
		return co_relay_calendar_error( 401, 'unauthorized', 'Invalid or inactive API key.' );
	}

	if ( ! co_relay_calendar_provider_configured( $provider ) ) {
		// Fail here with a clear message instead of redirecting into Google's/
		// Microsoft's own confusing "missing client_id" error page.
		return co_relay_calendar_error( 503, 'provider_not_configured', ucfirst( $provider ) . ' Calendar Sync is not yet configured on the relay server.' );
	}

	// Single-use, short-lived ticket — /start/confirm only ever needs this
	// opaque token, never the raw key again, keeping the key's exposure to
	// exactly one request line in this server's own access log.
	$token = wp_generate_password( 32, false );
	set_transient(
		'co_relay_pending_connect_' . $token,
		[
			'key_hash'   => $key_data['hash'],
			'return_url' => $return_url,
			'provider'   => $provider,
		],
		5 * MINUTE_IN_SECONDS
	);

	$label = CO_Relay_DB::get_key_label( $key_data['hash'] );
	co_relay_calendar_render_confirm_page( $provider, $label, $token );
	exit;
}

function co_relay_calendar_start_confirm( WP_REST_Request $request ) {
	$provider = (string) $request->get_param( 'provider' );
	$token    = sanitize_text_field( (string) $request->get_param( 'token' ) );

	$transient_key = 'co_relay_pending_connect_' . $token;
	$pending       = $token ? get_transient( $transient_key ) : false;

	if ( ! $pending || $pending['provider'] !== $provider ) {
		wp_die( esc_html__( 'This calendar connection link is invalid or has expired. Please try connecting again.', 'co-ai-relay' ), '', [ 'response' => 400 ] );
	}

	// Single-use: whether this succeeds or the visitor reloads, the ticket
	// is spent the moment it's read.
	delete_transient( $transient_key );

	$state = CO_Relay_Crypto::sign_state( [
		'key_hash'   => $pending['key_hash'],
		'return_url' => $pending['return_url'],
		'nonce'      => wp_generate_password( 12, false ),
	] );

	$class = co_relay_calendar_provider_class( $provider );
	nocache_headers();
	header( 'Referrer-Policy: no-referrer' );
	wp_redirect( $class::auth_url( $state ) ); // phpcs:ignore WordPress.Security.SafeRedirect -- destination is Google's/Microsoft's own fixed OAuth host, not user input.
	exit;
}

/**
 * Interstitial shown before handing off to Google/Microsoft, naming the
 * account that will receive calendar access. Deliberately plain HTML with
 * no external assets — this page is reached from outside the WP admin, by
 * a browser that may not be logged into anything on this server.
 */
function co_relay_calendar_render_confirm_page( string $provider, string $label, string $token ): void {
	$provider_name = ucfirst( $provider );
	$confirm_url   = rest_url( "co-relay/v1/calendar/{$provider}/start/confirm" ) . '?token=' . rawurlencode( $token );

	nocache_headers();
	header( 'Content-Type: text/html; charset=utf-8' );
	header( 'Referrer-Policy: no-referrer' );
	?>
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>Connect <?php echo esc_html( $provider_name ); ?> Calendar</title>
<style>
	body { font-family: -apple-system, sans-serif; max-width: 480px; margin: 60px auto; padding: 0 20px; color: #1d2327; }
	.account { background: #f0f0f1; border-radius: 6px; padding: 12px 16px; font-weight: 600; margin: 16px 0; }
	.warning { color: #a94442; font-size: 14px; }
	.btn { display: inline-block; margin-top: 20px; padding: 10px 20px; background: #2271b1; color: #fff; text-decoration: none; border-radius: 4px; }
</style>
</head>
<body>
	<h2>Connect your <?php echo esc_html( $provider_name ); ?> Calendar</h2>
	<p>You're about to grant calendar access to this Client Octopus account:</p>
	<p class="account"><?php echo esc_html( $label ); ?></p>
	<p class="warning">If you did not just click "Connect Calendar" from your own Client Octopus dashboard, close this tab — do not continue.</p>
	<a class="btn" href="<?php echo esc_url( $confirm_url ); ?>">Continue to <?php echo esc_html( $provider_name ); ?></a>
</body>
</html>
	<?php
}

// ── OAuth callback ───────────────────────────────────────────────────────────

function co_relay_calendar_callback( WP_REST_Request $request ) {
	$provider = (string) $request->get_param( 'provider' );
	$code     = (string) $request->get_param( 'code' );
	$state    = (string) $request->get_param( 'state' );

	$payload = CO_Relay_Crypto::verify_state( $state );
	if ( ! $payload || empty( $payload['key_hash'] ) || empty( $payload['return_url'] ) ) {
		wp_die( esc_html__( 'This calendar connection link is invalid or has expired. Please try connecting again.', 'co-ai-relay' ), '', [ 'response' => 400 ] );
	}

	if ( ! $code ) {
		wp_redirect( add_query_arg( 'calendar_connect_error', rawurlencode( $provider ), $payload['return_url'] ) );
		exit;
	}

	$class    = co_relay_calendar_provider_class( $provider );
	$exchange = $class::exchange_code( $code );

	if ( is_wp_error( $exchange ) ) {
		wp_redirect( add_query_arg( 'calendar_connect_error', rawurlencode( $exchange->get_error_message() ), $payload['return_url'] ) );
		exit;
	}

	CO_Relay_DB::upsert_calendar_token( $payload['key_hash'], $provider, $exchange['access_token'], $exchange['refresh_token'], $exchange['expires_at'] );

	// Include which provider just connected so the install can mark it
	// connected directly, rather than needing to immediately re-poll
	// /calendar/busy (subject to the same per-key rate limit as a manual
	// "Sync now") just to confirm what this callback already knows for a fact.
	wp_redirect( add_query_arg( [ 'calendar_connected' => '1', 'provider' => $provider ], $payload['return_url'] ) );
	exit;
}

// ── Busy periods (polled by each install's 15-min cron) ─────────────────────

function co_relay_calendar_busy( WP_REST_Request $request ) {
	$params  = $request->get_json_params();
	$raw_key = sanitize_text_field( $params['relay_api_key'] ?? '' );

	if ( ! $raw_key ) {
		return co_relay_calendar_error( 401, 'unauthorized', 'relay_api_key is required.' );
	}

	$key_data = CO_Relay_Auth::validate( $raw_key );
	if ( ! $key_data ) {
		return co_relay_calendar_error( 401, 'unauthorized', 'Invalid or inactive API key.' );
	}

	$key_hash = $key_data['hash'];

	// The normal caller is a 15-min cron (or a one-off sync right after
	// connecting); 3 minutes still comfortably allows both without opening
	// the door to a tight retry loop hammering Google/Microsoft.
	if ( co_relay_calendar_rate_limited( $key_hash, 'busy', 3 * MINUTE_IN_SECONDS ) ) {
		return co_relay_calendar_error( 429, 'rate_limited', 'Too many requests. Please wait a few minutes and try again.' );
	}

	$max_days_ahead = max( 1, (int) ( $params['max_days_ahead'] ?? 30 ) );
	$range_start    = new DateTime( 'now', new DateTimeZone( 'UTC' ) );
	$range_end      = ( clone $range_start )->modify( "+{$max_days_ahead} days" );

	$connected = [ 'google' => false, 'microsoft' => false ];
	$busy      = [];
	$errors    = [];

	foreach ( [ 'google', 'microsoft' ] as $provider ) {
		$token = CO_Relay_DB::get_calendar_token( $key_hash, $provider );
		if ( ! $token ) {
			continue;
		}
		$connected[ $provider ] = true;

		$access_token = co_relay_calendar_valid_access_token( $key_hash, $provider );
		if ( is_wp_error( $access_token ) ) {
			// Best-effort — the install's next cron tick tries again — but
			// surface *why*, since a silently-empty busy[] here previously
			// looked identical to "genuinely no busy time right now."
			$errors[ $provider ] = $access_token->get_error_code() . ': ' . $access_token->get_error_message();
			continue;
		}

		$class   = co_relay_calendar_provider_class( $provider );
		$periods = $class::get_busy( $access_token, $range_start, $range_end );
		if ( is_wp_error( $periods ) ) {
			$errors[ $provider ] = $periods->get_error_code() . ': ' . $periods->get_error_message();
			continue;
		}

		foreach ( $periods as [ $starts_at, $ends_at, $title ] ) {
			$busy[] = [
				'provider'  => $provider,
				'starts_at' => $starts_at->format( 'c' ),
				'ends_at'   => $ends_at->format( 'c' ),
				'title'     => $title,
			];
		}
	}

	return new WP_REST_Response( [ 'success' => true, 'connected' => $connected, 'busy' => $busy, 'errors' => $errors ], 200 );
}

// ── Write-back: create / delete an event ─────────────────────────────────────

function co_relay_calendar_create_event( WP_REST_Request $request ) {
	$params  = $request->get_json_params();
	$raw_key = sanitize_text_field( $params['relay_api_key'] ?? '' );

	$key_data = $raw_key ? CO_Relay_Auth::validate( $raw_key ) : null;
	if ( ! $key_data ) {
		return co_relay_calendar_error( 401, 'unauthorized', 'Invalid or inactive API key.' );
	}

	$provider = sanitize_key( $params['provider'] ?? '' );
	if ( ! in_array( $provider, [ 'google', 'microsoft' ], true ) ) {
		return co_relay_calendar_error( 400, 'invalid_request', 'provider must be google or microsoft.' );
	}

	// Legitimate volume here is naturally low (one call per real booking) —
	// this is just a guard against a bug or retry loop, not normal traffic.
	if ( co_relay_calendar_rate_limited( $key_data['hash'], 'events_' . $provider, 2 ) ) {
		return co_relay_calendar_error( 429, 'rate_limited', 'Too many requests. Please wait a moment and try again.' );
	}

	$access_token = co_relay_calendar_valid_access_token( $key_data['hash'], $provider );
	if ( is_wp_error( $access_token ) ) {
		return co_relay_calendar_error( 409, $access_token->get_error_code(), $access_token->get_error_message() );
	}

	try {
		$starts_at = new DateTime( (string) ( $params['starts_at'] ?? '' ), new DateTimeZone( 'UTC' ) );
	} catch ( Exception $e ) {
		return co_relay_calendar_error( 400, 'invalid_request', 'starts_at must be a valid ISO 8601 datetime.' );
	}

	$class  = co_relay_calendar_provider_class( $provider );
	$result = $class::create_event( $access_token, [
		'starts_at'        => $starts_at,
		'duration_minutes' => max( 5, (int) ( $params['duration_minutes'] ?? 30 ) ),
		'summary'          => sanitize_text_field( $params['summary'] ?? '' ),
		'description'      => sanitize_textarea_field( $params['description'] ?? '' ),
		'attendee_email'   => sanitize_email( $params['attendee_email'] ?? '' ),
	] );

	if ( is_wp_error( $result ) ) {
		return co_relay_calendar_error( 502, $result->get_error_code(), $result->get_error_message() );
	}

	return new WP_REST_Response( [ 'success' => true, 'external_event_id' => $result ], 201 );
}

function co_relay_calendar_delete_event( WP_REST_Request $request ) {
	$params  = $request->get_json_params();
	$raw_key = sanitize_text_field( $params['relay_api_key'] ?? '' );

	$key_data = $raw_key ? CO_Relay_Auth::validate( $raw_key ) : null;
	if ( ! $key_data ) {
		return co_relay_calendar_error( 401, 'unauthorized', 'Invalid or inactive API key.' );
	}

	$provider = sanitize_key( $params['provider'] ?? '' );
	if ( ! in_array( $provider, [ 'google', 'microsoft' ], true ) ) {
		return co_relay_calendar_error( 400, 'invalid_request', 'provider must be google or microsoft.' );
	}

	if ( co_relay_calendar_rate_limited( $key_data['hash'], 'events_' . $provider, 2 ) ) {
		return co_relay_calendar_error( 429, 'rate_limited', 'Too many requests. Please wait a moment and try again.' );
	}

	$access_token = co_relay_calendar_valid_access_token( $key_data['hash'], $provider );
	if ( is_wp_error( $access_token ) ) {
		// Already disconnected — nothing to delete, not an error worth failing on.
		return new WP_REST_Response( [ 'success' => true ], 200 );
	}

	$external_id = (string) $request->get_param( 'external_id' );
	$class       = co_relay_calendar_provider_class( $provider );
	$result      = $class::delete_event( $access_token, $external_id );

	if ( is_wp_error( $result ) ) {
		return co_relay_calendar_error( 502, $result->get_error_code(), $result->get_error_message() );
	}

	return new WP_REST_Response( [ 'success' => true ], 200 );
}

// ── Disconnect ───────────────────────────────────────────────────────────────

function co_relay_calendar_disconnect( WP_REST_Request $request ) {
	$provider = (string) $request->get_param( 'provider' );
	$params   = $request->get_json_params();
	$raw_key  = sanitize_text_field( $params['relay_api_key'] ?? '' );

	$key_data = $raw_key ? CO_Relay_Auth::validate( $raw_key ) : null;
	if ( ! $key_data ) {
		return co_relay_calendar_error( 401, 'unauthorized', 'Invalid or inactive API key.' );
	}

	CO_Relay_DB::delete_calendar_token( $key_data['hash'], $provider );

	return new WP_REST_Response( [ 'success' => true ], 200 );
}
