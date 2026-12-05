<?php
/**
 * CO AI Relay — Microsoft 365 / Outlook (Graph API) OAuth + calendar client.
 *
 * Same centralized-token model as CO_Relay_Google_Calendar — one relay-owned
 * OAuth app (co_relay_microsoft_client_id/secret) shared across every
 * install. Uses the 'common' tenant endpoint so both work/school accounts
 * and personal Microsoft accounts (Outlook.com) can connect.
 *
 * Uses /me/calendarView (a plain list of events in a time range) rather than
 * /me/calendar/getSchedule — simpler for a single "my own calendar" busy
 * check, and doesn't require specifying a target mailbox schedule.
 */

declare( strict_types=1 );

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class CO_Relay_Microsoft_Calendar {

	private const AUTH_URL  = 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize';
	private const TOKEN_URL = 'https://login.microsoftonline.com/common/oauth2/v2.0/token';
	private const API_BASE  = 'https://graph.microsoft.com/v1.0';
	private const SCOPE     = 'offline_access Calendars.ReadWrite';

	private static function redirect_uri(): string {
		return rest_url( 'co-relay/v1/calendar/microsoft/callback' );
	}

	public static function auth_url( string $state ): string {
		return add_query_arg( [
			'client_id'     => get_option( 'co_relay_microsoft_client_id', '' ),
			'redirect_uri'  => self::redirect_uri(),
			'response_type' => 'code',
			'response_mode' => 'query',
			'scope'         => self::SCOPE,
			'state'         => $state,
		], self::AUTH_URL );
	}

	/**
	 * @return array{access_token: string, refresh_token: string, expires_at: string}|WP_Error
	 */
	public static function exchange_code( string $code ): array|WP_Error {
		$response = wp_remote_post( self::TOKEN_URL, [
			'timeout' => 20,
			'body'    => [
				'code'          => $code,
				'client_id'     => get_option( 'co_relay_microsoft_client_id', '' ),
				'client_secret' => get_option( 'co_relay_microsoft_client_secret', '' ),
				'redirect_uri'  => self::redirect_uri(),
				'grant_type'    => 'authorization_code',
				'scope'         => self::SCOPE,
			],
		] );

		return self::parse_token_response( $response, true );
	}

	/**
	 * @return array{access_token: string, refresh_token: string, expires_at: string}|WP_Error
	 */
	public static function refresh( string $refresh_token ): array|WP_Error {
		$response = wp_remote_post( self::TOKEN_URL, [
			'timeout' => 20,
			'body'    => [
				'refresh_token' => $refresh_token,
				'client_id'     => get_option( 'co_relay_microsoft_client_id', '' ),
				'client_secret' => get_option( 'co_relay_microsoft_client_secret', '' ),
				'grant_type'    => 'refresh_token',
				'scope'         => self::SCOPE,
			],
		] );

		// Microsoft OFTEN rotates the refresh_token on refresh, but doesn't
		// guarantee it on every call — don't hard-fail a perfectly good access
		// token refresh just because no new refresh_token came back this time.
		// parse_token_response() still returns whatever refresh_token IS
		// present (possibly ''), so the caller can tell whether to persist a
		// new one or keep using the existing one.
		return self::parse_token_response( $response, false );
	}

	/**
	 * @return array{0: DateTime, 1: DateTime, 2: string}[]|WP_Error
	 */
	public static function get_busy( string $access_token, DateTime $range_start, DateTime $range_end ): array|WP_Error {
		// add_query_arg() does not URL-encode values — see the identical fix
		// and explanation in CO_Relay_Google_Calendar::get_busy().
		$url = add_query_arg( [
			'startDateTime' => rawurlencode( $range_start->format( 'c' ) ),
			'endDateTime'   => rawurlencode( $range_end->format( 'c' ) ),
			'$select'       => 'subject,start,end,showAs',
			'$top'          => 250,
		], self::API_BASE . '/me/calendarView' );

		$response = wp_remote_get( $url, [
			'timeout' => 20,
			'headers' => [
				'Authorization' => 'Bearer ' . $access_token,
				'Prefer'        => 'outlook.timezone="UTC"',
			],
		] );

		if ( is_wp_error( $response ) ) {
			return new WP_Error( 'microsoft_unreachable', $response->get_error_message() );
		}

		$data = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return new WP_Error( 'microsoft_api_error', $data['error']['message'] ?? 'Microsoft Graph API error.' );
		}

		$periods = [];
		$utc     = new DateTimeZone( 'UTC' );
		foreach ( $data['value'] ?? [] as $event ) {
			// "free" events (marked Free in Outlook) shouldn't block a slot.
			if ( 'free' === ( $event['showAs'] ?? '' ) ) {
				continue;
			}
			try {
				$periods[] = [
					new DateTime( $event['start']['dateTime'], $utc ),
					new DateTime( $event['end']['dateTime'], $utc ),
					(string) ( $event['subject'] ?? '' ),
				];
			} catch ( Exception $e ) {
				continue;
			}
		}

		return $periods;
	}

	/**
	 * @param array{starts_at: DateTime, duration_minutes: int, summary: string, description: string, attendee_email: string} $event
	 * @return string|WP_Error Microsoft's own event id.
	 */
	public static function create_event( string $access_token, array $event ): string|WP_Error {
		$ends_at = ( clone $event['starts_at'] )->modify( "+{$event['duration_minutes']} minutes" );

		$body = [
			'subject' => $event['summary'],
			'body'    => [ 'contentType' => 'text', 'content' => $event['description'] ],
			'start'   => [ 'dateTime' => $event['starts_at']->format( 'Y-m-d\TH:i:s' ), 'timeZone' => 'UTC' ],
			'end'     => [ 'dateTime' => $ends_at->format( 'Y-m-d\TH:i:s' ), 'timeZone' => 'UTC' ],
		];
		if ( ! empty( $event['attendee_email'] ) ) {
			$body['attendees'] = [ [ 'emailAddress' => [ 'address' => $event['attendee_email'] ], 'type' => 'required' ] ];
		}

		$response = wp_remote_post( self::API_BASE . '/me/events', [
			'timeout' => 20,
			'headers' => [
				'Authorization' => 'Bearer ' . $access_token,
				'Content-Type'  => 'application/json',
			],
			'body'    => wp_json_encode( $body ),
		] );

		if ( is_wp_error( $response ) ) {
			return new WP_Error( 'microsoft_unreachable', $response->get_error_message() );
		}

		$data = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( empty( $data['id'] ) ) {
			return new WP_Error( 'microsoft_api_error', $data['error']['message'] ?? 'Microsoft Graph did not return an event id.' );
		}

		return $data['id'];
	}

	public static function delete_event( string $access_token, string $event_id ): bool|WP_Error {
		$response = wp_remote_request( self::API_BASE . '/me/events/' . rawurlencode( $event_id ), [
			'method'  => 'DELETE',
			'timeout' => 20,
			'headers' => [ 'Authorization' => 'Bearer ' . $access_token ],
		] );

		if ( is_wp_error( $response ) ) {
			return new WP_Error( 'microsoft_unreachable', $response->get_error_message() );
		}

		$status = (int) wp_remote_retrieve_response_code( $response );
		if ( $status >= 300 && 404 !== $status ) {
			return new WP_Error( 'microsoft_api_error', sprintf( 'Microsoft Graph delete failed with status %d.', $status ) );
		}

		return true;
	}

	/**
	 * @return array{access_token: string, refresh_token: string, expires_at: string}|WP_Error
	 */
	private static function parse_token_response( $response, bool $expect_refresh_token ): array|WP_Error {
		if ( is_wp_error( $response ) ) {
			return new WP_Error( 'microsoft_unreachable', $response->get_error_message() );
		}

		$data = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( 200 !== (int) wp_remote_retrieve_response_code( $response ) || empty( $data['access_token'] ) ) {
			return new WP_Error( 'microsoft_oauth_error', $data['error_description'] ?? ( $data['error'] ?? 'Microsoft OAuth token exchange failed.' ) );
		}

		if ( $expect_refresh_token && empty( $data['refresh_token'] ) ) {
			return new WP_Error( 'microsoft_no_refresh_token', 'Microsoft did not return a refresh token.' );
		}

		return [
			'access_token'  => $data['access_token'],
			'refresh_token' => $data['refresh_token'] ?? '',
			'expires_at'    => gmdate( 'Y-m-d H:i:s', time() + (int) ( $data['expires_in'] ?? 3600 ) ),
		];
	}
}
