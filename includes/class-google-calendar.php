<?php
/**
 * CO AI Relay — Google Calendar OAuth + API client.
 *
 * The relay holds ONE Google OAuth client (co_relay_google_client_id/secret,
 * vendor-configured once) shared across every Client Octopus install —
 * individual installs never see a Google client secret or token, matching
 * how CO_Relay_OpenAI already centralizes the OpenAI key. redirect_uri is
 * fixed to this relay's own callback route, since Google requires an exact,
 * pre-registered URI and a plugin running on thousands of customer domains
 * can't each register their own.
 */

declare( strict_types=1 );

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class CO_Relay_Google_Calendar {

	private const AUTH_URL  = 'https://accounts.google.com/o/oauth2/v2/auth';
	private const TOKEN_URL = 'https://oauth2.googleapis.com/token';
	private const API_BASE  = 'https://www.googleapis.com/calendar/v3';
	private const SCOPE     = 'https://www.googleapis.com/auth/calendar';

	private static function redirect_uri(): string {
		return rest_url( 'co-relay/v1/calendar/google/callback' );
	}

	public static function auth_url( string $state ): string {
		return add_query_arg( [
			'client_id'              => get_option( 'co_relay_google_client_id', '' ),
			'redirect_uri'           => self::redirect_uri(),
			'response_type'          => 'code',
			'scope'                  => self::SCOPE,
			'access_type'            => 'offline',
			'prompt'                 => 'consent', // force a refresh_token even on a repeat connect.
			'state'                  => $state,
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
				'client_id'     => get_option( 'co_relay_google_client_id', '' ),
				'client_secret' => get_option( 'co_relay_google_client_secret', '' ),
				'redirect_uri'  => self::redirect_uri(),
				'grant_type'    => 'authorization_code',
			],
		] );

		return self::parse_token_response( $response, true );
	}

	/**
	 * @return array{access_token: string, expires_at: string}|WP_Error
	 */
	public static function refresh( string $refresh_token ): array|WP_Error {
		$response = wp_remote_post( self::TOKEN_URL, [
			'timeout' => 20,
			'body'    => [
				'refresh_token' => $refresh_token,
				'client_id'     => get_option( 'co_relay_google_client_id', '' ),
				'client_secret' => get_option( 'co_relay_google_client_secret', '' ),
				'grant_type'    => 'refresh_token',
			],
		] );

		return self::parse_token_response( $response, false );
	}

	/**
	 * Uses events.list rather than freeBusy.query — the latter is a
	 * privacy-preserving API that deliberately returns only time ranges, never
	 * event titles, so it can't support showing the real event name as the
	 * Time Off block label. events.list gives us the same busy/free signal
	 * ourselves (via each event's `transparency`, matching freeBusy's own
	 * semantics — "Free" events are still excluded) plus the title, mirroring
	 * the same approach CO_Relay_Microsoft_Calendar::get_busy() already uses.
	 *
	 * @return array{0: DateTime, 1: DateTime, 2: string}[]|WP_Error
	 */
	public static function get_busy( string $access_token, DateTime $range_start, DateTime $range_end ): array|WP_Error {
		// add_query_arg() does not URL-encode values — an ISO 8601 timestamp's
		// "+00:00" offset contains a literal '+', which gets decoded as a
		// space by the time it reaches Google's server (standard
		// application/x-www-form-urlencoded query-string handling), silently
		// corrupting the date and producing a 400 Bad Request. Encode
		// explicitly rather than relying on add_query_arg() to do it.
		$url = add_query_arg( [
			'timeMin'      => rawurlencode( $range_start->format( 'c' ) ),
			'timeMax'      => rawurlencode( $range_end->format( 'c' ) ),
			'singleEvents' => 'true', // expands recurring events into individual instances.
			'orderBy'      => 'startTime',
			'maxResults'   => 250,
		], self::API_BASE . '/calendars/primary/events' );

		$response = wp_remote_get( $url, [
			'timeout' => 20,
			'headers' => [ 'Authorization' => 'Bearer ' . $access_token ],
		] );

		if ( is_wp_error( $response ) ) {
			return new WP_Error( 'google_unreachable', $response->get_error_message() );
		}

		$data = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return new WP_Error( 'google_api_error', $data['error']['message'] ?? 'Google Calendar API error.' );
		}

		$periods = [];
		$utc     = new DateTimeZone( 'UTC' );
		foreach ( $data['items'] ?? [] as $event ) {
			if ( 'cancelled' === ( $event['status'] ?? '' ) || 'transparent' === ( $event['transparency'] ?? '' ) ) {
				continue; // Cancelled, or explicitly marked "Free" — doesn't block availability.
			}

			try {
				if ( ! empty( $event['start']['dateTime'] ) ) {
					// Google's dateTime always carries the event's own UTC
					// offset (e.g. +01:00 for BST) — PHP's DateTime silently
					// IGNORES the $utc constructor argument whenever the
					// string itself already specifies an offset, so the
					// object would otherwise keep that local offset as its
					// internal timezone instead of true UTC. setTimezone()
					// forces the actual conversion (adjusting the wall-clock
					// time, not just relabeling it) — without it, a BST event
					// created 1–6pm was coming out an hour later everywhere
					// downstream that naively formats without an offset.
					$start = ( new DateTime( $event['start']['dateTime'], $utc ) )->setTimezone( $utc );
					$end   = ( new DateTime( $event['end']['dateTime'], $utc ) )->setTimezone( $utc );
				} elseif ( ! empty( $event['start']['date'] ) ) {
					// All-day event — date-only, no timezone info. Google itself
					// resolves this against the calendar's own timezone, which
					// the relay has no independent way to know; treated as UTC
					// midnight-to-midnight as a simple, predictable approximation.
					$start = new DateTime( $event['start']['date'], $utc );
					$end   = new DateTime( $event['end']['date'], $utc );
				} else {
					continue;
				}
			} catch ( Exception $e ) {
				continue;
			}

			$periods[] = [ $start, $end, (string) ( $event['summary'] ?? '' ) ];
		}

		return $periods;
	}

	/**
	 * @param array{starts_at: DateTime, duration_minutes: int, summary: string, description: string, attendee_email: string} $event
	 * @return string|WP_Error Google's own event id.
	 */
	public static function create_event( string $access_token, array $event ): string|WP_Error {
		$ends_at = ( clone $event['starts_at'] )->modify( "+{$event['duration_minutes']} minutes" );

		$body = [
			'summary'     => $event['summary'],
			'description' => $event['description'],
			'start'       => [ 'dateTime' => $event['starts_at']->format( 'c' ) ],
			'end'         => [ 'dateTime' => $ends_at->format( 'c' ) ],
		];
		if ( ! empty( $event['attendee_email'] ) ) {
			$body['attendees'] = [ [ 'email' => $event['attendee_email'] ] ];
		}

		$response = wp_remote_post( self::API_BASE . '/calendars/primary/events', [
			'timeout' => 20,
			'headers' => [
				'Authorization' => 'Bearer ' . $access_token,
				'Content-Type'  => 'application/json',
			],
			'body'    => wp_json_encode( $body ),
		] );

		if ( is_wp_error( $response ) ) {
			return new WP_Error( 'google_unreachable', $response->get_error_message() );
		}

		$data = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( empty( $data['id'] ) ) {
			return new WP_Error( 'google_api_error', $data['error']['message'] ?? 'Google Calendar did not return an event id.' );
		}

		return $data['id'];
	}

	public static function delete_event( string $access_token, string $event_id ): bool|WP_Error {
		$response = wp_remote_request( self::API_BASE . '/calendars/primary/events/' . rawurlencode( $event_id ), [
			'method'  => 'DELETE',
			'timeout' => 20,
			'headers' => [ 'Authorization' => 'Bearer ' . $access_token ],
		] );

		if ( is_wp_error( $response ) ) {
			return new WP_Error( 'google_unreachable', $response->get_error_message() );
		}

		$status = (int) wp_remote_retrieve_response_code( $response );
		// 410 Gone = already deleted — treat as success.
		if ( $status >= 300 && 404 !== $status && 410 !== $status ) {
			return new WP_Error( 'google_api_error', sprintf( 'Google Calendar delete failed with status %d.', $status ) );
		}

		return true;
	}

	/**
	 * @return array{access_token: string, refresh_token: string, expires_at: string}|array{access_token: string, expires_at: string}|WP_Error
	 */
	private static function parse_token_response( $response, bool $expect_refresh_token ): array|WP_Error {
		if ( is_wp_error( $response ) ) {
			return new WP_Error( 'google_unreachable', $response->get_error_message() );
		}

		$data = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( 200 !== (int) wp_remote_retrieve_response_code( $response ) || empty( $data['access_token'] ) ) {
			return new WP_Error( 'google_oauth_error', $data['error_description'] ?? ( $data['error'] ?? 'Google OAuth token exchange failed.' ) );
		}

		$expires_at = gmdate( 'Y-m-d H:i:s', time() + (int) ( $data['expires_in'] ?? 3600 ) );

		if ( $expect_refresh_token ) {
			if ( empty( $data['refresh_token'] ) ) {
				return new WP_Error( 'google_no_refresh_token', 'Google did not return a refresh token — the owner may need to revoke prior access at myaccount.google.com/permissions and reconnect.' );
			}
			return [
				'access_token'  => $data['access_token'],
				'refresh_token' => $data['refresh_token'],
				'expires_at'    => $expires_at,
			];
		}

		return [
			'access_token' => $data['access_token'],
			'expires_at'   => $expires_at,
		];
	}
}
