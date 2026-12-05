<?php
/**
 * CO AI Relay — API key authentication.
 *
 * Validates an incoming relay_api_key by hashing it with SHA-256
 * and looking it up in the co_relay_keys table.
 */

declare( strict_types=1 );

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class CO_Relay_Auth {

	/**
	 * Validate a raw relay_api_key.
	 *
	 * @param  string $raw_key  The key sent in the request body.
	 * @return array|null       { hash, plan } on success; null if invalid/inactive.
	 */
	public static function validate( string $raw_key ): ?array {
		global $wpdb;

		if ( strlen( $raw_key ) < 16 ) {
			error_log( 'CO Relay auth: key too short (len=' . strlen( $raw_key ) . ').' );
			return null;
		}

		$hash = hash( 'sha256', $raw_key );

		// Check if the key exists at all (regardless of active status).
		$row = $wpdb->get_row(
			$wpdb->prepare(
				"SELECT api_key_hash, plan, active FROM {$wpdb->prefix}co_relay_keys
				 WHERE api_key_hash = %s",
				$hash
			),
			ARRAY_A
		);

		if ( ! $row ) {
			error_log( 'CO Relay auth: no row found for hash ' . substr( $hash, 0, 12 ) . '… Key length=' . strlen( $raw_key ) . '.' );
			return null;
		}

		if ( ! (int) $row['active'] ) {
			error_log( 'CO Relay auth: key found but inactive. Hash=' . substr( $hash, 0, 12 ) . '…' );
			return null;
		}

		return [
			'hash' => $hash,
			'plan' => $row['plan'],
		];
	}

}
