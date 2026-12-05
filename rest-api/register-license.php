<?php
/**
 * CO AI Relay — REST endpoint: POST /wp-json/co-relay/v1/register-license
 *
 * Called by Client Octopus installs on license activation and periodically
 * on admin_init to ensure the relay DB always has the current key — without
 * depending on Freemius webhook delivery.
 *
 * A client-submitted license_key/license_id is never trusted on its own:
 * this handler independently verifies the license against the Freemius
 * product API (using a server-side Bearer token never exposed to clients)
 * before writing anything to the relay DB. See:
 * https://freemius.com/help/help/api/licenses/retrieve/.md
 *
 * Request body (JSON):
 *   license_key  string  required  Raw Freemius license secret key.
 *   license_id   int     required  Freemius license ID.
 *   product_id   int     required  Must match co_relay_freemius_product_id.
 *   plan         string  optional  Ignored — the plan is resolved from Freemius, not trusted from the client.
 *   user_email   string  optional  Agency admin email (for display).
 *
 * Success: { success: true }
 * Errors:
 *   403  Integration disabled, product_id mismatch, or rate limited.
 *   400  Missing/invalid fields.
 *   502  Could not verify the license against Freemius.
 */

declare( strict_types=1 );

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

add_action( 'rest_api_init', static function (): void {
	register_rest_route(
		'co-relay/v1',
		'/register-license',
		[
			'methods'             => 'POST',
			'callback'            => 'co_relay_register_license_handler',
			'permission_callback' => '__return_true',
		]
	);
} );

/**
 * Simple IP-based throttle so this public endpoint can't be used to hammer
 * the Freemius API with license_id guesses.
 */
function co_relay_register_license_rate_limited(): bool {
	$ip = sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ?? '' ) );
	if ( '' === $ip ) {
		return false;
	}
	$transient_key = 'co_relay_reglic_' . md5( $ip );
	if ( get_transient( $transient_key ) ) {
		return true;
	}
	set_transient( $transient_key, 1, 30 );
	return false;
}

function co_relay_register_license_handler( WP_REST_Request $request ): WP_REST_Response {

	if ( ! get_option( 'co_relay_freemius_enabled', false ) ) {
		return new WP_REST_Response( [ 'success' => false, 'message' => 'Freemius integration is not enabled.' ], 403 );
	}

	if ( co_relay_register_license_rate_limited() ) {
		return new WP_REST_Response( [ 'success' => false, 'message' => 'Too many requests.' ], 403 );
	}

	$params      = $request->get_json_params();
	// Not sanitize_text_field() — see the matching comment in process.php.
	// This value is verified via hash_equals() against Freemius's own record
	// below, so it must arrive byte-for-byte unmodified.
	$license_key = trim( (string) ( $params['license_key'] ?? '' ) );
	$license_id  = (int) ( $params['license_id'] ?? 0 );
	$product_id  = (int) ( $params['product_id'] ?? 0 );
	$user_email  = sanitize_email( $params['user_email'] ?? '' );

	if ( strlen( $license_key ) < 16 || $license_id <= 0 ) {
		return new WP_REST_Response( [ 'success' => false, 'message' => 'Invalid license_key or license_id.' ], 400 );
	}

	$configured_product_id = (int) get_option( 'co_relay_freemius_product_id', 0 );
	if ( ! $configured_product_id || $product_id !== $configured_product_id ) {
		return new WP_REST_Response( [ 'success' => false, 'message' => 'Product ID mismatch.' ], 403 );
	}

	$api_token = get_option( 'co_relay_freemius_api_token', '' );
	if ( ! $api_token ) {
		error_log( 'CO Relay register-license: co_relay_freemius_api_token is not configured; refusing self-registration.' );
		return new WP_REST_Response( [ 'success' => false, 'message' => 'Verification is not configured.' ], 502 );
	}

	$license = co_relay_fetch_freemius_license( $configured_product_id, $license_id, $api_token );
	if ( is_wp_error( $license ) ) {
		error_log( 'CO Relay register-license: Freemius verification failed — ' . $license->get_error_message() );
		return new WP_REST_Response( [ 'success' => false, 'message' => 'Could not verify license.' ], 502 );
	}

	$real_secret_key = (string) ( $license['secret_key'] ?? '' );
	if ( ! $real_secret_key || ! hash_equals( $real_secret_key, $license_key ) ) {
		error_log( 'CO Relay register-license: license_key mismatch for license_id=' . $license_id );
		return new WP_REST_Response( [ 'success' => false, 'message' => 'License key does not match.' ], 400 );
	}

	if ( ! empty( $license['is_cancelled'] ) ) {
		return new WP_REST_Response( [ 'success' => false, 'message' => 'License is cancelled.' ], 400 );
	}

	$expiration = $license['expiration'] ?? null;
	if ( $expiration && strtotime( (string) $expiration ) < time() ) {
		return new WP_REST_Response( [ 'success' => false, 'message' => 'License is expired.' ], 400 );
	}

	$plan_id = (int) ( $license['plan_id'] ?? 0 );
	$plan    = CO_Relay_FreemiusWebhook::resolve_plan( $plan_id );

	CO_Relay_DB::upsert_freemius_license(
		$real_secret_key,
		$license_id,
		$plan,
		$user_email,
		$user_email ?: 'Self-registered'
	);

	error_log( 'CO Relay register-license: verified and upserted license_id=' . $license_id . ' plan=' . $plan );

	return new WP_REST_Response( [ 'success' => true ], 200 );
}

/**
 * Fetch a license record directly from the Freemius product API, using the
 * server-side Bearer token. Returns the decoded license array, or WP_Error
 * on any network/auth/not-found failure.
 *
 * @return array<string,mixed>|WP_Error
 */
function co_relay_fetch_freemius_license( int $product_id, int $license_id, string $api_token ) {
	$url = sprintf(
		'https://api.freemius.com/v1/products/%d/licenses/%d.json',
		$product_id,
		$license_id
	);

	$response = wp_safe_remote_get(
		$url,
		[
			'timeout' => 8,
			'headers' => [
				'Authorization' => 'Bearer ' . $api_token,
				'Accept'        => 'application/json',
			],
		]
	);

	if ( is_wp_error( $response ) ) {
		return $response;
	}

	$code = wp_remote_retrieve_response_code( $response );
	if ( 200 !== $code ) {
		return new WP_Error( 'freemius_api_error', 'Freemius API returned HTTP ' . $code );
	}

	$body = json_decode( wp_remote_retrieve_body( $response ), true );
	if ( ! is_array( $body ) || empty( $body['id'] ) || (int) $body['id'] !== $license_id ) {
		return new WP_Error( 'freemius_api_bad_response', 'Unexpected response shape from Freemius API.' );
	}

	return $body;
}

/**
 * Fetch a user record directly from the Freemius product API, using the
 * server-side Bearer token. Used as a fallback when a webhook payload's own
 * user object doesn't carry a usable name/email (see
 * CO_Relay_FreemiusWebhook::handle()) — pulls the current, authoritative
 * record straight from Freemius rather than trusting an incomplete payload.
 *
 * @return array<string,mixed>|WP_Error
 */
function co_relay_fetch_freemius_user( int $product_id, int $user_id, string $api_token ) {
	$url = sprintf(
		'https://api.freemius.com/v1/products/%d/users/%d.json',
		$product_id,
		$user_id
	);

	$response = wp_safe_remote_get(
		$url,
		[
			'timeout' => 8,
			'headers' => [
				'Authorization' => 'Bearer ' . $api_token,
				'Accept'        => 'application/json',
			],
		]
	);

	if ( is_wp_error( $response ) ) {
		return $response;
	}

	$code = wp_remote_retrieve_response_code( $response );
	if ( 200 !== $code ) {
		return new WP_Error( 'freemius_api_error', 'Freemius API returned HTTP ' . $code );
	}

	$body = json_decode( wp_remote_retrieve_body( $response ), true );
	if ( ! is_array( $body ) || empty( $body['id'] ) || (int) $body['id'] !== $user_id ) {
		return new WP_Error( 'freemius_api_bad_response', 'Unexpected response shape from Freemius API.' );
	}

	return $body;
}
