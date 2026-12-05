<?php
/**
 * CO AI Relay — Freemius webhook REST endpoint.
 *
 * POST /wp-json/co-relay/v1/freemius-webhook
 *
 * Receives license lifecycle events from Freemius and keeps the
 * co_relay_keys table in sync automatically.
 *
 * Security: the request body is signed by Freemius using HMAC-SHA256
 * with the developer secret key. The signature is in the X-FS-Signature
 * header. If Freemius Integration is disabled or the secret key is not
 * configured, all webhook requests are rejected.
 */

declare( strict_types=1 );

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

add_action( 'rest_api_init', static function (): void {
	register_rest_route(
		'co-relay/v1',
		'/freemius-webhook',
		[
			'methods'             => 'POST',
			'callback'            => 'co_relay_freemius_webhook_handler',
			'permission_callback' => '__return_true',
		]
	);
} );

function co_relay_freemius_webhook_handler( WP_REST_Request $request ): WP_REST_Response {

	// ── Guard: Freemius integration must be enabled ───────────────────────────

	if ( ! get_option( 'co_relay_freemius_enabled', false ) ) {
		error_log( 'CO Relay webhook: Freemius integration is not enabled.' );
		return new WP_REST_Response( [ 'success' => false, 'message' => 'Freemius integration is not enabled.' ], 403 );
	}

	$secret_key = get_option( 'co_relay_freemius_secret_key', '' );
	if ( ! $secret_key ) {
		error_log( 'CO Relay webhook: Freemius secret key is not configured.' );
		return new WP_REST_Response( [ 'success' => false, 'message' => 'Freemius secret key is not configured.' ], 503 );
	}

	// ── Signature verification ────────────────────────────────────────────────

	$raw_body    = $request->get_body();
	$all_headers = $request->get_headers();

	$signature = $request->get_header( 'x-signature' );

	if ( ! $signature ) {
		error_log( 'CO Relay webhook: missing signature. All header keys: ' . wp_json_encode( array_keys( $all_headers ) ) );
		return new WP_REST_Response( [ 'success' => false, 'message' => 'Missing webhook signature.' ], 401 );
	}

	$expected = hash_hmac( 'sha256', $raw_body, $secret_key );
	if ( ! hash_equals( $expected, $signature ) ) {
		error_log( 'CO Relay webhook: signature mismatch. Got: ' . substr( $signature, 0, 16 ) . '… Expected: ' . substr( $expected, 0, 16 ) . '…' );
		return new WP_REST_Response( [ 'success' => false, 'message' => 'Invalid webhook signature.' ], 401 );
	}

	// ── Parse payload ─────────────────────────────────────────────────────────

	$payload = json_decode( $raw_body, true );

	if ( ! is_array( $payload ) ) {
		error_log( 'CO Relay webhook: invalid JSON payload.' );
		return new WP_REST_Response( [ 'success' => false, 'message' => 'Invalid JSON payload.' ], 400 );
	}

	// ── Dispatch ──────────────────────────────────────────────────────────────

	CO_Relay_FreemiusWebhook::handle( $payload );

	return new WP_REST_Response( [ 'success' => true ], 200 );
}
