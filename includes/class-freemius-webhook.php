<?php
/**
 * CF AI Relay — Freemius webhook event handler.
 *
 * Processes parsed webhook payloads from Freemius and keeps
 * the cf_relay_keys table in sync with license status.
 *
 * Plan ID → relay plan tier mapping is stored in two wp_options:
 *   cf_relay_freemius_plan_pro_id    (Freemius numeric plan ID → 'pro')
 *   cf_relay_freemius_plan_agency_id (Freemius numeric plan ID → 'agency')
 */

declare( strict_types=1 );

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class CF_Relay_FreemiusWebhook {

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
		$user_name   = sanitize_text_field( $user['name'] ?? ( $user['first'] ?? '' ) . ' ' . ( $user['last'] ?? '' ) );

		if ( in_array( $type, self::ACTIVATE_EVENTS, true ) ) {
			if ( ! $secret_key ) {
				return false;
			}
			$plan = self::resolve_plan( $plan_id );
			CF_Relay_DB::upsert_freemius_license( $secret_key, $license_id, $plan, $user_email, trim( $user_name ) );
			return true;
		}

		if ( in_array( $type, self::DEACTIVATE_EVENTS, true ) ) {
			CF_Relay_DB::deactivate_freemius_license( $license_id );
			return true;
		}

		if ( in_array( $type, self::PLAN_CHANGE_EVENTS, true ) ) {
			$plan = self::resolve_plan( $plan_id );
			CF_Relay_DB::update_freemius_plan( $license_id, $plan );
			return true;
		}

		// Unrecognised event — log but don't error.
		error_log( "CF AI Relay: unhandled Freemius event '{$type}'" );
		return false;
	}

	/**
	 * Resolve a Freemius numeric plan ID to a relay plan tier ('pro'|'agency').
	 * Falls back to 'pro' if the plan ID doesn't match either configured value.
	 *
	 * @param  int    $freemius_plan_id
	 * @return string 'pro' or 'agency'
	 */
	public static function resolve_plan( int $freemius_plan_id ): string {
		$agency_id = (int) get_option( 'cf_relay_freemius_plan_agency_id', 0 );
		if ( $agency_id && $freemius_plan_id === $agency_id ) {
			return 'agency';
		}
		// Default to 'pro' for any unmatched plan ID.
		return 'pro';
	}
}
