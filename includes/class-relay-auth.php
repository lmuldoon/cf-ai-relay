<?php
/**
 * CF AI Relay — API key authentication.
 *
 * Validates an incoming relay_api_key by hashing it with SHA-256
 * and looking it up in the cf_relay_keys table.
 */

declare( strict_types=1 );

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class CF_Relay_Auth {

	/**
	 * Validate a raw relay_api_key.
	 *
	 * @param  string $raw_key  The key sent in the request body.
	 * @return array|null       { hash, plan } on success; null if invalid/inactive.
	 */
	public static function validate( string $raw_key ): ?array {
		global $wpdb;

		if ( strlen( $raw_key ) < 16 ) {
			return null;
		}

		$hash = hash( 'sha256', $raw_key );

		$row = $wpdb->get_row(
			$wpdb->prepare(
				"SELECT api_key_hash, plan FROM {$wpdb->prefix}cf_relay_keys
				 WHERE api_key_hash = %s AND active = 1",
				$hash
			),
			ARRAY_A
		);

		if ( ! $row ) {
			return null;
		}

		return [
			'hash' => $hash,
			'plan' => $row['plan'],
		];
	}
}
