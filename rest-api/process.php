<?php
/**
 * CF AI Relay — REST endpoint: POST /wp-json/cf-relay/v1/process
 *
 * Request body (JSON):
 *   relay_api_key  string  required  The key issued to this ClientFlow install.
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

function cf_relay_register_routes(): void {
	register_rest_route(
		'cf-relay/v1',
		'/process',
		[
			'methods'             => 'POST',
			'callback'            => 'cf_relay_process_handler',
			'permission_callback' => '__return_true',
		]
	);
}

function cf_relay_process_handler( WP_REST_Request $request ): WP_REST_Response {
	$params        = $request->get_json_params();
	$raw_key       = sanitize_text_field( $params['relay_api_key'] ?? '' );
	$action        = sanitize_key( $params['action'] ?? '' );
	$text          = sanitize_textarea_field( $params['text'] ?? '' );
	$brief         = sanitize_textarea_field( $params['brief'] ?? '' );

	// ── 1. Validate API key ───────────────────────────────────────────────────

	if ( ! $raw_key ) {
		return cf_relay_error( 401, 'unauthorized', 'relay_api_key is required.' );
	}

	$key_data = CF_Relay_Auth::validate( $raw_key );
	if ( ! $key_data ) {
		return cf_relay_error( 401, 'unauthorized', 'Invalid or inactive API key.' );
	}

	$key_hash = $key_data['hash'];
	$plan     = $key_data['plan'];

	// ── 2. Rate limit ─────────────────────────────────────────────────────────

	if ( CF_Relay_Quota::is_rate_limited( $key_hash ) ) {
		return cf_relay_error( 429, 'rate_limited', 'Too many requests. Please wait a moment and try again.' );
	}

	CF_Relay_Quota::set_rate_limit( $key_hash );

	// ── 3. Validate action and text ───────────────────────────────────────────

	$valid_actions = [ 'improve', 'shorten', 'persuasive', 'generate' ];
	if ( ! in_array( $action, $valid_actions, true ) ) {
		return cf_relay_error( 400, 'invalid_request', 'action must be one of: ' . implode( ', ', $valid_actions ) );
	}

	if ( '' === $text && 'generate' !== $action ) {
		return cf_relay_error( 400, 'invalid_request', 'text is required.' );
	}

	if ( 'generate' === $action && '' === $brief && '' === $text ) {
		return cf_relay_error( 400, 'invalid_request', 'brief or text is required for the generate action.' );
	}

	// ── 4. Reserve quota slot (atomic) ────────────────────────────────────────

	$limit    = CF_Relay_Quota::limit_for_plan( $plan );
	$reserved = CF_Relay_DB::try_reserve_request( $key_hash, $plan, $limit );

	if ( ! $reserved ) {
		$used   = CF_Relay_DB::get_monthly_count( $key_hash );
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

	$openai_result = CF_Relay_OpenAI::call( $action, $text, $brief );

	if ( is_wp_error( $openai_result ) ) {
		CF_Relay_DB::release_request( $key_hash );
		return cf_relay_error( 502, 'openai_error', $openai_result->get_error_message() );
	}

	// ── 6. Accumulate token usage (best-effort, non-blocking) ─────────────────

	CF_Relay_DB::add_tokens( $key_hash, $openai_result['tokens_used'] );

	$remaining = max( 0, $limit - CF_Relay_DB::get_monthly_count( $key_hash ) );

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

function cf_relay_error( int $status, string $code, string $message ): WP_REST_Response {
	return new WP_REST_Response(
		[
			'success' => false,
			'code'    => $code,
			'message' => $message,
		],
		$status
	);
}
