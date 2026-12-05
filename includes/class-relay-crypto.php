<?php
/**
 * CO AI Relay — encryption at rest for Google/Microsoft calendar tokens.
 *
 * These tokens are meaningfully more sensitive than the relay's own OpenAI
 * key (a refresh token grants ongoing calendar read/write access to a real
 * agency's account) and are the ONE thing this relay stores per-install
 * rather than owning centrally, so they're encrypted rather than stored
 * plain the way the OpenAI key option is.
 *
 * Keyed off a dedicated secret constant (CO_RELAY_CRYPTO_KEY, define in this
 * site's wp-config.php) rather than wp_salt() — the relay is a small,
 * dedicated install where a purpose-specific secret is easy to manage and
 * rotate independently of WordPress's own auth cookies.
 *
 * encrypt() uses AES-256-GCM (authenticated encryption — a tampered or
 * bit-flipped ciphertext fails to decrypt instead of silently producing
 * corrupted "plaintext"). Every token already stored in the DB before this
 * change was written with the older AES-256-CBC scheme (no auth tag), so
 * decrypt() still recognises and accepts that legacy format — otherwise
 * every customer's already-connected Google/Microsoft calendar would break
 * outright the moment this shipped. Tokens migrate to GCM automatically the
 * next time they're written (a fresh connect, or the routine refresh-token
 * rotation in rest-api/calendar.php) — no manual backfill needed.
 */

declare( strict_types=1 );

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class CO_Relay_Crypto {

	/**
	 * Prefix marking a ciphertext blob as the newer AES-256-GCM format, so
	 * decrypt() can tell it apart from a legacy AES-256-CBC blob (which has
	 * no such marker — just a 16-byte IV followed by ciphertext).
	 */
	private const GCM_MAGIC = 'CRG1';

	private static function key(): string {
		$secret = defined( 'CO_RELAY_CRYPTO_KEY' ) ? CO_RELAY_CRYPTO_KEY : wp_salt( 'auth' );
		return hash( 'sha256', $secret, true );
	}

	public static function encrypt( string $plaintext ): string {
		$iv  = random_bytes( 12 );
		$tag = '';
		$ciphertext = openssl_encrypt( $plaintext, 'aes-256-gcm', self::key(), OPENSSL_RAW_DATA, $iv, $tag, '', 16 );
		if ( false === $ciphertext ) {
			return '';
		}
		return base64_encode( self::GCM_MAGIC . $iv . $tag . $ciphertext );
	}

	public static function decrypt( string $encoded ): string {
		$raw = base64_decode( $encoded );
		if ( ! is_string( $raw ) || '' === $raw ) {
			return '';
		}

		if ( 0 === strpos( $raw, self::GCM_MAGIC ) ) {
			return self::decrypt_gcm( substr( $raw, strlen( self::GCM_MAGIC ) ) );
		}

		return self::decrypt_cbc_legacy( $raw );
	}

	private static function decrypt_gcm( string $raw ): string {
		if ( strlen( $raw ) < 12 + 16 ) {
			return '';
		}
		$iv         = substr( $raw, 0, 12 );
		$tag        = substr( $raw, 12, 16 );
		$ciphertext = substr( $raw, 28 );
		$plaintext  = openssl_decrypt( $ciphertext, 'aes-256-gcm', self::key(), OPENSSL_RAW_DATA, $iv, $tag );
		return false === $plaintext ? '' : $plaintext;
	}

	/**
	 * Pre-GCM-migration format: plain AES-256-CBC, no auth tag. Kept
	 * indefinitely so tokens encrypted before this change keep working
	 * until they're naturally rewritten in the new format.
	 */
	private static function decrypt_cbc_legacy( string $raw ): string {
		if ( strlen( $raw ) < 17 ) {
			return '';
		}
		$iv         = substr( $raw, 0, 16 );
		$ciphertext = substr( $raw, 16 );
		return (string) openssl_decrypt( $ciphertext, 'aes-256-cbc', self::key(), OPENSSL_RAW_DATA, $iv );
	}

	/**
	 * Sign an OAuth `state` payload so the callback can trust it wasn't
	 * tampered with in transit through Google/Microsoft's redirect. Also
	 * enforces expiry + single-use via a short-lived transient keyed off the
	 * signed token itself — a bare HMAC alone never expires and can be
	 * replayed indefinitely, which is unnecessary risk for a value that only
	 * ever needs to live for the few seconds of one OAuth consent redirect.
	 */
	public static function sign_state( array $payload ): string {
		$payload['ts'] = time();
		$encoded       = base64_encode( wp_json_encode( $payload ) );
		$sig           = hash_hmac( 'sha256', $encoded, self::key() );
		$token         = $encoded . '.' . $sig;

		set_transient( 'co_relay_state_' . hash( 'sha256', $token ), 1, 10 * MINUTE_IN_SECONDS );

		return $token;
	}

	/**
	 * @return array|null Decoded payload, or null if the signature is
	 *                     invalid, expired (>10 min old), or already used.
	 */
	public static function verify_state( string $state ): ?array {
		$parts = explode( '.', $state, 2 );
		if ( 2 !== count( $parts ) ) {
			return null;
		}
		[ $encoded, $sig ] = $parts;

		if ( ! hash_equals( hash_hmac( 'sha256', $encoded, self::key() ), $sig ) ) {
			return null;
		}

		$transient_key = 'co_relay_state_' . hash( 'sha256', $state );
		if ( ! get_transient( $transient_key ) ) {
			// Expired (transient TTL lapsed) or already consumed by a prior callback.
			return null;
		}
		delete_transient( $transient_key );

		$payload = json_decode( base64_decode( $encoded ), true );
		return is_array( $payload ) ? $payload : null;
	}
}
