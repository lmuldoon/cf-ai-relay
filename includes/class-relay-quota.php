<?php
/**
 * CO AI Relay — Quota and rate limit enforcement.
 *
 * Two layers of protection:
 *   1. Per-key rate limit: max 1 request per CO_RELAY_RATE_LIMIT_SECONDS (WP transient).
 *   2. Monthly quota: plan-based request ceiling checked against co_relay_usage.
 */

declare( strict_types=1 );

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class CO_Relay_Quota {

	/**
	 * Monthly quota limits by plan.
	 */
	public static function limit_for_plan( string $plan ): int {
		return 'agency' === $plan ? CO_RELAY_QUOTA_AGENCY : CO_RELAY_QUOTA_PRO;
	}

	/**
	 * Atomically claim the rate-limit slot for this key, if free.
	 *
	 * A separate is_rate_limited()-then-set_rate_limit() pair (the previous
	 * shape of this class) leaves a check-then-set gap two near-simultaneous
	 * requests could both slip through — collapsed into one call so there's
	 * no gap to race. wp_cache_add() is atomic on a real persistent object
	 * cache (Redis/Memcached); falls back to a plain transient check on
	 * sites without one (same best-effort behaviour as before there).
	 *
	 * @param  string $key_hash
	 * @return bool   true = claimed (not rate limited, proceed); false = already claimed within the window.
	 */
	public static function claim_rate_limit( string $key_hash ): bool {
		$transient_key = 'co_relay_rl_' . substr( $key_hash, 0, 32 );

		if ( wp_using_ext_object_cache() ) {
			return wp_cache_add( $transient_key, 1, 'co_relay_rate_limit', CO_RELAY_RATE_LIMIT_SECONDS );
		}

		if ( get_transient( $transient_key ) ) {
			return false;
		}
		set_transient( $transient_key, 1, CO_RELAY_RATE_LIMIT_SECONDS );
		return true;
	}

	/**
	 * Check whether the monthly quota is exhausted.
	 *
	 * @param  string $key_hash
	 * @param  string $plan
	 * @return array  { allowed: bool, used: int, limit: int, resets: string }
	 */
	public static function check_quota( string $key_hash, string $plan ): array {
		$used  = CO_Relay_DB::get_monthly_count( $key_hash );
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
