<?php
/**
 * CF AI Relay — OpenAI API wrapper.
 *
 * Sends requests to gpt-4o-mini via wp_remote_post.
 * The OpenAI key is stored in wp_options as 'cf_relay_openai_key' (no autoload).
 */

declare( strict_types=1 );

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class CF_Relay_OpenAI {

	private const MODEL      = 'gpt-4o-mini';
	private const MAX_TOKENS = 600;
	private const TEMP       = 0.7;
	private const TIMEOUT    = 30;
	private const RETRY_DELAY_SECONDS = 2;

	/**
	 * Call OpenAI for the given action.
	 *
	 * Retries once after a short delay on transient errors (429, 5xx).
	 *
	 * @param  string $action  improve|shorten|persuasive|generate
	 * @param  string $text    The section text to process.
	 * @param  string $brief   Optional brief (only for generate action).
	 * @return array|WP_Error  { result: string, tokens_used: int }
	 */
	public static function call( string $action, string $text, string $brief = '' ) {
		$api_key = get_option( 'cf_relay_openai_key', '' );

		if ( ! $api_key ) {
			return new WP_Error( 'no_openai_key', 'OpenAI API key is not configured.' );
		}

		[ $system_prompt, $user_prompt ] = self::build_prompts( $action, $text, $brief );

		$body = wp_json_encode( [
			'model'       => self::MODEL,
			'max_tokens'  => self::MAX_TOKENS,
			'temperature' => self::TEMP,
			'messages'    => [
				[ 'role' => 'system', 'content' => $system_prompt ],
				[ 'role' => 'user',   'content' => $user_prompt ],
			],
		] );

		$last_error = null;

		for ( $attempt = 0; $attempt < 2; $attempt++ ) {
			if ( $attempt > 0 ) {
				sleep( self::RETRY_DELAY_SECONDS );
			}

			$result = self::send_request( $api_key, $body );

			if ( ! is_wp_error( $result ) ) {
				return $result;
			}

			$last_error = $result;

			// Only retry on transient errors — network failures, rate limits, or 5xx.
			if ( ! in_array( $result->get_error_code(), [ 'openai_rate_limited', 'openai_server_error', 'openai_request_failed' ], true ) ) {
				break;
			}
		}

		return $last_error;
	}

	/**
	 * Execute a single HTTP request to OpenAI.
	 *
	 * @return array|WP_Error
	 */
	private static function send_request( string $api_key, string $body ) {
		$response = wp_remote_post(
			'https://api.openai.com/v1/chat/completions',
			[
				'timeout' => self::TIMEOUT,
				'headers' => [
					'Authorization' => 'Bearer ' . $api_key,
					'Content-Type'  => 'application/json',
				],
				'body'    => $body,
			]
		);

		if ( is_wp_error( $response ) ) {
			return new WP_Error( 'openai_request_failed', $response->get_error_message() );
		}

		$code = wp_remote_retrieve_response_code( $response );
		$data = json_decode( wp_remote_retrieve_body( $response ), true );

		if ( 429 === $code ) {
			$msg = $data['error']['message'] ?? 'OpenAI rate limit reached.';
			return new WP_Error( 'openai_rate_limited', $msg );
		}

		if ( $code >= 500 ) {
			$msg = $data['error']['message'] ?? 'OpenAI server error.';
			return new WP_Error( 'openai_server_error', $msg );
		}

		if ( $code !== 200 ) {
			$msg = $data['error']['message'] ?? 'OpenAI returned an error.';
			return new WP_Error( 'openai_error', $msg );
		}

		$result      = trim( $data['choices'][0]['message']['content'] ?? '' );
		$tokens_used = (int) ( $data['usage']['total_tokens'] ?? 0 );

		if ( '' === $result ) {
			return new WP_Error( 'openai_empty', 'OpenAI returned an empty response.' );
		}

		return [
			'result'      => $result,
			'tokens_used' => $tokens_used,
		];
	}

	/**
	 * Build the system + user prompts for each action.
	 *
	 * @return array  [system_prompt, user_prompt]
	 */
	private static function build_prompts( string $action, string $text, string $brief ): array {
		switch ( $action ) {
			case 'improve':
				return [
					'You are an expert proposal writer. Improve the following text to be clearer, more professional, and more compelling. Return only the improved text, no commentary.',
					$text,
				];

			case 'shorten':
				return [
					'You are an expert editor. Make the following text more concise without losing the key points. Return only the shortened text.',
					$text,
				];

			case 'persuasive':
				return [
					'You are a skilled copywriter. Rewrite the following text to be more persuasive and compelling to a potential client. Return only the rewritten text.',
					$text,
				];

			case 'generate':
				return [
					'You are an expert proposal writer. Write a professional proposal section based on the brief provided. Return only the section text, no headings or commentary.',
					$brief ?: $text,
				];

			default:
				return [
					'You are an expert proposal writer. Improve the following text. Return only the improved text.',
					$text,
				];
		}
	}
}
