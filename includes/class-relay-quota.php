<?php
/**
 * CF AI Relay — Quota and rate limit enforcement.
 *
 * Two layers of protection:
 *   1. Per-key rate limit: max 1 request per CF_RELAY_RATE_LIMIT_SECONDS (WP transient).
 *   2. Monthly quota: plan-based request ceiling checked against cf_relay_usage.
 */

declare( strict_types=1 );

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class CF_Relay_Quota {

	/**
	 * Monthly quota limits by plan.
	 */
	private static function limit_for_plan( string $plan ): int {
		return 'agency' === $plan ? CF_RELAY_QUOTA_AGENCY : CF_RELAY_QUOTA_PRO;
	}

	/**
	 * Check whether the rate limit is currently active for this key.
	 *
	 * @param  string $key_hash
	 * @return bool  true = rate limited (block the request).
	 */
	public static function is_rate_limited( string $key_hash ): bool {
		$transient_key = 'cf_relay_rl_' . substr( $key_hash, 0, 32 );
		return (bool) get_transient( $transient_key );
	}

	/**
	 * Set the rate limit transient for this key (call AFTER a successful request).
	 *
	 * @param string $key_hash
	 */
	public static function set_rate_limit( string $key_hash ): void {
		$transient_key = 'cf_relay_rl_' . substr( $key_hash, 0, 32 );
		set_transient( $transient_key, 1, CF_RELAY_RATE_LIMIT_SECONDS );
	}

	/**
	 * Check whether the monthly quota is exhausted.
	 *
	 * @param  string $key_hash
	 * @param  string $plan
	 * @return array  { allowed: bool, used: int, limit: int, resets: string }
	 */
	public static function check_quota( string $key_hash, string $plan ): array {
		$used  = CF_Relay_DB::get_monthly_count( $key_hash );
		$limit = self::limit_for_plan( $plan );

		// First day of next month.
		$resets = gmdate( 'j F', mktime( 0, 0, 0, (int) gmdate( 'n' ) + 1, 1 ) );

		return [
			'allowed' => $used < $limit,
			'used'    => $used,
			'limit'   => $limit,
			'resets'  => $resets,
		];
	}
}
