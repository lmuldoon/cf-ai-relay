<?php
/**
 * CO AI Relay — Freemius webhook event handler.
 *
 * Processes parsed webhook payloads from Freemius and keeps
 * the co_relay_keys table in sync with license status.
 *
 * Plan ID → relay plan tier mapping only actually checks one wp_option:
 *   co_relay_freemius_plan_agency_id (Freemius numeric plan ID → 'agency')
 * Any plan ID that doesn't match it resolves to 'pro' by default — see
 * resolve_plan() below. co_relay_freemius_plan_pro_id (settable on the
 * admin page) is stored for symmetry/future use but isn't consulted here.
 */

declare( strict_types=1 );

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class CO_Relay_FreemiusWebhook {

	/**
	 * Events that indicate a license should be active.
	 */
	private const ACTIVATE_EVENTS = [
		'license.created',    // new purchase
		'license.activated',  // reactivated on a site
		'subscription.created', // renewal
	];

	/**
	 * Events that indicate a license should be deactivated.
	 */
	private const DEACTIVATE_EVENTS = [
		'subscription.cancelled',
		'license.expired',
		'license.cancelled',
		'license.deactivated',
	];

	/**
	 * Events that indicate a plan change (upgrade or downgrade).
	 */
	private const PLAN_CHANGE_EVENTS = [
		'install.plan.changed',
		'install.plan.downgraded',
	];

	/**
	 * Handle a parsed Freemius webhook payload.
	 *
	 * @param  array $payload  Decoded JSON body from Freemius.
	 * @return bool            True if the event was recognised and handled.
	 */
	public static function handle( array $payload ): bool {
		$type    = $payload['type'] ?? '';
		$objects = $payload['objects'] ?? [];
		$license = $objects['license'] ?? null;
		$user    = $objects['user'] ?? [];

		if ( ! $license || ! isset( $license['id'] ) ) {
			// Some events don't carry a license (install-only events). Ignore.
			return false;
		}

		$license_id  = (int) $license['id'];
		$secret_key  = $license['secret_key'] ?? '';
		$plan_id     = (int) ( $license['plan_id'] ?? 0 );
		$user_email  = sanitize_email( $user['email'] ?? '' );
		$user_name   = trim( sanitize_text_field( $user['name'] ?? ( $user['first'] ?? '' ) . ' ' . ( $user['last'] ?? '' ) ) );

		if ( in_array( $type, self::ACTIVATE_EVENTS, true ) ) {
			if ( ! $secret_key ) {
				return false;
			}

			// The webhook payload's own user object sometimes doesn't carry a
			// usable name/email (observed in production). Rather than store a
			// blank label, fall back to a direct Freemius API lookup — same
			// authoritative-source pattern register-license.php already uses,
			// keyed by whichever user ID the payload does provide.
			if ( '' === $user_email && '' === $user_name ) {
				$user_id = (int) ( $user['id'] ?? $license['user_id'] ?? 0 );
				if ( $user_id ) {
					$fetched = self::fetch_user_fallback( $user_id );
					if ( $fetched ) {
						$user_email = sanitize_email( $fetched['email'] ?? '' );
						$user_name  = trim( sanitize_text_field(
							$fetched['name'] ?? ( $fetched['first'] ?? '' ) . ' ' . ( $fetched['last'] ?? '' )
						) );
					}
				}
			}

			$plan = self::resolve_plan( $plan_id );
			CO_Relay_DB::upsert_freemius_license( $secret_key, $license_id, $plan, $user_email, $user_name );
			return true;
		}

		if ( in_array( $type, self::DEACTIVATE_EVENTS, true ) ) {
			CO_Relay_DB::deactivate_freemius_license( $license_id );
			return true;
		}

		if ( in_array( $type, self::PLAN_CHANGE_EVENTS, true ) ) {
			$plan = self::resolve_plan( $plan_id );
			CO_Relay_DB::update_freemius_plan( $license_id, $plan );
			return true;
		}

		// Unrecognised event — log but don't error.
		error_log( "CO AI Relay: unhandled Freemius event '{$type}'" );
		return false;
	}

	/**
	 * Look up a user directly from the Freemius API when a webhook payload's
	 * own user object didn't carry a usable name/email. Requires the same
	 * product ID + API Bearer token configuration register-license.php uses.
	 * Fails silently (returns null) on any error — an incomplete label is a
	 * cosmetic admin-panel issue, not worth failing the whole webhook event
	 * over.
	 *
	 * @return array<string,mixed>|null
	 */
	private static function fetch_user_fallback( int $user_id ): ?array {
		$product_id = (int) get_option( 'co_relay_freemius_product_id', 0 );
		$api_token  = get_option( 'co_relay_freemius_api_token', '' );

		if ( ! $product_id || ! $api_token ) {
			return null;
		}

		$user = co_relay_fetch_freemius_user( $product_id, $user_id, $api_token );
		if ( is_wp_error( $user ) ) {
			error_log( 'CO Relay webhook: user fallback lookup failed for user_id=' . $user_id . ' — ' . $user->get_error_message() );
			return null;
		}

		return $user;
	}

	/**
	 * Resolve a Freemius numeric plan ID to a relay plan tier ('pro'|'agency').
	 * Falls back to 'pro' if the plan ID doesn't match either configured value.
	 *
	 * @param  int    $freemius_plan_id
	 * @return string 'pro' or 'agency'
	 */
	public static function resolve_plan( int $freemius_plan_id ): string {
		$agency_id = (int) get_option( 'co_relay_freemius_plan_agency_id', 0 );
		if ( $agency_id && $freemius_plan_id === $agency_id ) {
			return 'agency';
		}
		// Default to 'pro' for any unmatched plan ID.
		return 'pro';
	}
}
