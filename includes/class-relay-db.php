<?php
/**
 * CO AI Relay — Database schema and queries.
 *
 * Two tables:
 *   co_relay_keys   — registered API keys (one per agency install)
 *   co_relay_usage  — monthly request counts per key
 */

declare( strict_types=1 );

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class CO_Relay_DB {

	// ── Schema ────────────────────────────────────────────────────────────────

	public static function create_tables(): void {
		global $wpdb;

		$charset = $wpdb->get_charset_collate();

		$keys_table = $wpdb->prefix . 'co_relay_keys';
		$usage_table = $wpdb->prefix . 'co_relay_usage';

		$sql = "
		CREATE TABLE {$keys_table} (
			id                  INT NOT NULL AUTO_INCREMENT,
			api_key_hash        VARCHAR(64) NOT NULL UNIQUE,
			plan                ENUM('pro','agency') NOT NULL DEFAULT 'pro',
			label               VARCHAR(255) DEFAULT NULL,
			active              TINYINT(1) NOT NULL DEFAULT 1,
			source              ENUM('manual','freemius') NOT NULL DEFAULT 'manual',
			freemius_license_id BIGINT DEFAULT NULL,
			freemius_user_email VARCHAR(255) DEFAULT NULL,
			created_at          DATETIME DEFAULT NULL,
			PRIMARY KEY (id),
			KEY freemius_license_id (freemius_license_id)
		) ENGINE=InnoDB {$charset};

		CREATE TABLE {$usage_table} (
			id            INT NOT NULL AUTO_INCREMENT,
			api_key_hash  VARCHAR(64) NOT NULL,
			plan          ENUM('pro','agency') NOT NULL,
			month         VARCHAR(7) NOT NULL,
			request_count INT NOT NULL DEFAULT 0,
			tokens_used   INT NOT NULL DEFAULT 0,
			last_request  DATETIME DEFAULT NULL,
			PRIMARY KEY (id),
			UNIQUE KEY api_key_month (api_key_hash, month),
			KEY month (month)
		) ENGINE=InnoDB {$charset};
		";

		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		dbDelta( $sql );
	}

	// ── Keys ──────────────────────────────────────────────────────────────────

	/**
	 * Get all registered keys for the admin UI.
	 */
	public static function get_all_keys(): array {
		global $wpdb;

		return $wpdb->get_results(
			"SELECT id, api_key_hash, plan, label, active, source, freemius_license_id, freemius_user_email, created_at
			 FROM {$wpdb->prefix}co_relay_keys
			 ORDER BY created_at DESC",
			ARRAY_A
		) ?: [];
	}

	/**
	 * Register a new API key. Accepts the raw UUID; stores SHA-256 hash.
	 *
	 * @return bool
	 */
	public static function add_key( string $raw_key, string $plan, string $label ): bool {
		global $wpdb;

		return (bool) $wpdb->insert(
			$wpdb->prefix . 'co_relay_keys',
			[
				'api_key_hash' => hash( 'sha256', $raw_key ),
				'plan'         => $plan,
				'label'        => sanitize_text_field( $label ),
				'active'       => 1,
				'created_at'   => current_time( 'mysql' ),
			],
			[ '%s', '%s', '%s', '%d', '%s' ]
		);
	}

	/**
	 * Set a key's active status.
	 */
	public static function set_key_active( int $id, bool $active ): void {
		global $wpdb;

		$wpdb->update(
			$wpdb->prefix . 'co_relay_keys',
			[ 'active' => $active ? 1 : 0 ],
			[ 'id' => $id ],
			[ '%d' ],
			[ '%d' ]
		);
	}

	/**
	 * Delete a key row permanently.
	 */
	public static function delete_key( int $id ): void {
		global $wpdb;

		$wpdb->delete( $wpdb->prefix . 'co_relay_keys', [ 'id' => $id ], [ '%d' ] );
	}

	// ── Freemius license sync ─────────────────────────────────────────────────

	/**
	 * Insert or update a Freemius-sourced license key.
	 * Called when Freemius fires a license-activation webhook.
	 *
	 * @param string $secret_key         Raw Freemius license secret key (will be hashed).
	 * @param int    $freemius_license_id Freemius's internal license ID.
	 * @param string $plan               'pro' or 'agency'.
	 * @param string $user_email         Agency's email from Freemius.
	 * @param string $label              Display name (agency user name).
	 */
	public static function upsert_freemius_license(
		string $secret_key,
		int    $freemius_license_id,
		string $plan,
		string $user_email,
		string $label
	): void {
		global $wpdb;

		$hash = hash( 'sha256', $secret_key );

		$wpdb->query(
			$wpdb->prepare(
				"INSERT INTO {$wpdb->prefix}co_relay_keys
				    (api_key_hash, plan, label, active, source, freemius_license_id, freemius_user_email, created_at)
				 VALUES (%s, %s, %s, 1, 'freemius', %d, %s, %s)
				 ON DUPLICATE KEY UPDATE
				    plan                = VALUES(plan),
				    label               = VALUES(label),
				    active              = 1,
				    freemius_license_id = VALUES(freemius_license_id),
				    freemius_user_email = VALUES(freemius_user_email)",
				$hash,
				$plan,
				$label ?: $user_email,
				$freemius_license_id,
				$user_email,
				current_time( 'mysql' )
			)
		);
	}

	/**
	 * Deactivate a Freemius license (subscription cancelled / license expired).
	 *
	 * @param int $freemius_license_id
	 */
	public static function deactivate_freemius_license( int $freemius_license_id ): void {
		global $wpdb;

		$wpdb->update(
			$wpdb->prefix . 'co_relay_keys',
			[ 'active' => 0 ],
			[ 'freemius_license_id' => $freemius_license_id ],
			[ '%d' ],
			[ '%d' ]
		);
	}

	/**
	 * Update the plan tier for a Freemius license (plan upgrade/downgrade).
	 *
	 * @param int    $freemius_license_id
	 * @param string $plan  'pro' or 'agency'.
	 */
	public static function update_freemius_plan( int $freemius_license_id, string $plan ): void {
		global $wpdb;

		$wpdb->update(
			$wpdb->prefix . 'co_relay_keys',
			[ 'plan' => $plan ],
			[ 'freemius_license_id' => $freemius_license_id ],
			[ '%s' ],
			[ '%d' ]
		);
	}

	// ── Usage ─────────────────────────────────────────────────────────────────

	/**
	 * Get current month's request count for a key.
	 */
	public static function get_monthly_count( string $key_hash ): int {
		global $wpdb;

		return (int) $wpdb->get_var(
			$wpdb->prepare(
				"SELECT request_count FROM {$wpdb->prefix}co_relay_usage
				 WHERE api_key_hash = %s AND month = %s",
				$key_hash,
				gmdate( 'Y-m' )
			)
		);
	}

	/**
	 * Atomically reserve one quota slot for this key.
	 *
	 * Uses a conditional ON DUPLICATE KEY UPDATE so the increment only fires
	 * when request_count is still under $limit. MySQL returns rows_affected = 0
	 * when the IF() leaves the value unchanged, giving us a race-free quota gate.
	 *
	 * @param  string $key_hash
	 * @param  string $plan
	 * @param  int    $limit  The quota ceiling for this plan.
	 * @return bool   true = slot reserved (allowed), false = quota exceeded.
	 */
	public static function try_reserve_request( string $key_hash, string $plan, int $limit ): bool {
		global $wpdb;

		$wpdb->query(
			$wpdb->prepare(
				"INSERT INTO {$wpdb->prefix}co_relay_usage
				    (api_key_hash, plan, month, request_count, last_request)
				 VALUES (%s, %s, %s, 1, %s)
				 ON DUPLICATE KEY UPDATE
				    request_count = IF(request_count < %d, request_count + 1, request_count),
				    last_request  = IF(request_count < %d, VALUES(last_request), last_request)",
				$key_hash,
				$plan,
				gmdate( 'Y-m' ),
				current_time( 'mysql' ),
				$limit,
				$limit
			)
		);

		return $wpdb->rows_affected > 0;
	}

	/**
	 * Roll back a reserved quota slot (called when the OpenAI request fails).
	 *
	 * @param string $key_hash
	 */
	public static function release_request( string $key_hash ): void {
		global $wpdb;

		$wpdb->query(
			$wpdb->prepare(
				"UPDATE {$wpdb->prefix}co_relay_usage
				 SET request_count = GREATEST(0, request_count - 1)
				 WHERE api_key_hash = %s AND month = %s",
				$key_hash,
				gmdate( 'Y-m' )
			)
		);
	}

	/**
	 * Accumulate tokens used for this key's current month.
	 *
	 * @param string $key_hash
	 * @param int    $tokens
	 */
	public static function add_tokens( string $key_hash, int $tokens ): void {
		global $wpdb;

		if ( $tokens <= 0 ) {
			return;
		}

		$wpdb->query(
			$wpdb->prepare(
				"UPDATE {$wpdb->prefix}co_relay_usage
				 SET tokens_used = tokens_used + %d
				 WHERE api_key_hash = %s AND month = %s",
				$tokens,
				$key_hash,
				gmdate( 'Y-m' )
			)
		);
	}

	/**
	 * Get usage data for all keys (for admin UI).
	 *
	 * @return array  Rows with api_key_hash, plan, month, request_count, tokens_used, last_request.
	 */
	public static function get_usage_this_month(): array {
		global $wpdb;

		return $wpdb->get_results(
			$wpdb->prepare(
				"SELECT u.api_key_hash, k.label, k.plan, u.request_count, u.tokens_used, u.last_request
				 FROM {$wpdb->prefix}co_relay_usage u
				 LEFT JOIN {$wpdb->prefix}co_relay_keys k ON k.api_key_hash = u.api_key_hash
				 WHERE u.month = %s
				 ORDER BY u.request_count DESC",
				gmdate( 'Y-m' )
			),
			ARRAY_A
		) ?: [];
	}
}
