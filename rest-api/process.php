<?php
/**
 * CO AI Relay — REST endpoint: POST /wp-json/co-relay/v1/process
 *
 * Request body (JSON):
 *   relay_api_key  string  required  The key issued to this Client Octopus install.
 *   action         string  required  improve|shorten|persuasive|generate
 *   text           string  required  The text to process.
 *   brief          string  optional  Description for the generate action.
 *
 * Success response:
 *   { success: true, result: string, tokens_used: int, remaining_requests: int }
 *
 * Error responses:
 *   401  { success: false, code: "unauthorized",     message: "..." }
 *   429  { success: false, code: "rate_limited",     message: "..." }
 *   429  { success: false, code: "quota_exceeded",   message: "...", remaining_requests: 0 }
 *   400  { success: false, code: "invalid_request",  message: "..." }
 *   502  { success: false, code: "openai_error",     message: "..." }
 */

declare( strict_types=1 );

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

function co_relay_register_routes(): void {
	register_rest_route(
		'co-relay/v1',
		'/process',
		[
			'methods'             => 'POST',
			'callback'            => 'co_relay_process_handler',
			'permission_callback' => '__return_true',
		]
	);
}

function co_relay_process_handler( WP_REST_Request $request ): WP_REST_Response {
	$params        = $request->get_json_params();
	// Not sanitize_text_field() — license/API keys are opaque secrets that can
	// legitimately contain any printable character, including %XX-looking
	// sequences (e.g. "%FC"), which sanitize_text_field() silently strips as
	// if it were suspicious user-facing text. That corrupted the key before
	// it ever reached the hash lookup below. trim() only, then compared via
	// hash — never rendered as HTML or used in unprepared SQL.
	$raw_key       = trim( (string) ( $params['relay_api_key'] ?? '' ) );
	$action        = sanitize_key( $params['action'] ?? '' );
	$text          = sanitize_textarea_field( $params['text'] ?? '' );
	$brief         = sanitize_textarea_field( $params['brief'] ?? '' );

	// ── 1. Validate API key ───────────────────────────────────────────────────

	if ( ! $raw_key ) {
		return co_relay_error( 401, 'unauthorized', 'relay_api_key is required.' );
	}

	$key_data = CO_Relay_Auth::validate( $raw_key );
	if ( ! $key_data ) {
		error_log( 'CO Relay process: auth failed. Key hash=' . substr( hash( 'sha256', $raw_key ), 0, 12 ) . '… Key length=' . strlen( $raw_key ) );
		return co_relay_error( 401, 'unauthorized', 'Invalid or inactive API key.' );
	}

	$key_hash = $key_data['hash'];
	$plan     = $key_data['plan'];

	// ── 2. Rate limit ─────────────────────────────────────────────────────────

	if ( ! CO_Relay_Quota::claim_rate_limit( $key_hash ) ) {
		return co_relay_error( 429, 'rate_limited', 'Too many requests. Please wait a moment and try again.' );
	}

	// ── 3. Validate action and text ───────────────────────────────────────────

	$valid_actions = [ 'improve', 'shorten', 'persuasive', 'generate' ];
	if ( ! in_array( $action, $valid_actions, true ) ) {
		return co_relay_error( 400, 'invalid_request', 'action must be one of: ' . implode( ', ', $valid_actions ) );
	}

	if ( '' === $text && 'generate' !== $action ) {
		return co_relay_error( 400, 'invalid_request', 'text is required.' );
	}

	if ( 'generate' === $action && '' === $brief && '' === $text ) {
		return co_relay_error( 400, 'invalid_request', 'brief or text is required for the generate action.' );
	}

	// ── 4. Reserve quota slot (atomic) ────────────────────────────────────────

	$limit    = CO_Relay_Quota::limit_for_plan( $plan );
	$reserved = CO_Relay_DB::try_reserve_request( $key_hash, $plan, $limit );

	if ( ! $reserved ) {
		$used   = CO_Relay_DB::get_monthly_count( $key_hash );
		$resets = gmdate( 'j F', mktime( 0, 0, 0, (int) gmdate( 'n' ) + 1, 1 ) );
		return new WP_REST_Response(
			[
				'success'            => false,
				'code'               => 'quota_exceeded',
				'message'            => sprintf(
					'Monthly AI limit reached (%d/%d). Resets 1 %s.',
					$used,
					$limit,
					$resets
				),
				'remaining_requests' => 0,
			],
			429
		);
	}

	// ── 5. Call OpenAI ────────────────────────────────────────────────────────

	$openai_result = CO_Relay_OpenAI::call( $action, $text, $brief );

	if ( is_wp_error( $openai_result ) ) {
		CO_Relay_DB::release_request( $key_hash );
		return co_relay_error( 502, 'openai_error', $openai_result->get_error_message() );
	}

	// ── 6. Accumulate token usage (best-effort, non-blocking) ─────────────────

	CO_Relay_DB::add_tokens( $key_hash, $openai_result['tokens_used'] );

	$remaining = max( 0, $limit - CO_Relay_DB::get_monthly_count( $key_hash ) );

	return new WP_REST_Response(
		[
			'success'            => true,
			'result'             => $openai_result['result'],
			'tokens_used'        => $openai_result['tokens_used'],
			'remaining_requests' => $remaining,
		],
		200
	);
}

function co_relay_error( int $status, string $code, string $message ): WP_REST_Response {
	return new WP_REST_Response(
		[
			'success' => false,
			'code'    => $code,
			'message' => $message,
		],
		$status
	);
}
