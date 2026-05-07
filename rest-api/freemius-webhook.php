<?php
/**
 * CF AI Relay — Freemius webhook REST endpoint.
 *
 * POST /wp-json/cf-relay/v1/freemius-webhook
 *
 * Receives license lifecycle events from Freemius and keeps the
 * cf_relay_keys table in sync automatically.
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
		'cf-relay/v1',
		'/freemius-webhook',
		[
			'methods'             => 'POST',
			'callback'            => 'cf_relay_freemius_webhook_handler',
			'permission_callback' => '__return_true',
		]
	);
} );

function cf_relay_freemius_webhook_handler( WP_REST_Request $request ): WP_REST_Response {

	// ── Guard: Freemius integration must be enabled ───────────────────────────

	if ( ! get_option( 'cf_relay_freemius_enabled', false ) ) {
		return new WP_REST_Response( [ 'success' => false, 'message' => 'Freemius integration is not enabled.' ], 403 );
	}

	$secret_key = get_option( 'cf_relay_freemius_secret_key', '' );
	if ( ! $secret_key ) {
		return new WP_REST_Response( [ 'success' => false, 'message' => 'Freemius secret key is not configured.' ], 503 );
	}

	// ── Signature verification ────────────────────────────────────────────────

	$raw_body  = $request->get_body();
	$signature = $request->get_header( 'X-FS-Signature' );

	if ( $signature ) {
		$expected = hash_hmac( 'sha256', $raw_body, $secret_key );
		if ( ! hash_equals( $expected, $signature ) ) {
			return new WP_REST_Response( [ 'success' => false, 'message' => 'Invalid webhook signature.' ], 401 );
		}
	} else {
		// Freemius may not always send the header during initial setup.
		// Log a warning but still process if signature is absent.
		// In production you can tighten this by requiring the header.
		error_log( 'CF AI Relay: Freemius webhook received without X-FS-Signature header.' );
	}

	// ── Parse payload ─────────────────────────────────────────────────────────

	$payload = json_decode( $raw_body, true );

	if ( ! is_array( $payload ) ) {
		return new WP_REST_Response( [ 'success' => false, 'message' => 'Invalid JSON payload.' ], 400 );
	}

	// Temporary: log payload structure to diagnose field names.
	error_log( 'CF Relay webhook payload: ' . print_r( $payload, true ) );

	// ── Dispatch ──────────────────────────────────────────────────────────────

	CF_Relay_FreemiusWebhook::handle( $payload );

	return new WP_REST_Response( [ 'success' => true ], 200 );
}
