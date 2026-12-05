<?php
/**
 * Plugin Name: CO AI Relay
 * Plugin URI:  https://clientoctopus.com
 * Description: AI relay server for Client Octopus. Holds the OpenAI key, validates API keys, enforces quotas, and proxies requests to OpenAI.
 * Version:     1.0.0
 * Author:      CodieVolt
 * License:     Proprietary
 *
 * This plugin runs on YOUR server (not agency installs).
 * It receives authenticated requests from Client Octopus plugin installs,
 * validates the relay_api_key, checks quotas, calls OpenAI, and returns results.
 */

declare( strict_types=1 );

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'CO_RELAY_VERSION', '1.0.0' );
define( 'CO_RELAY_DB_VERSION', '1.2.0' ); // bumped when schema changes
define( 'CO_RELAY_DIR', plugin_dir_path( __FILE__ ) );
define( 'CO_RELAY_URL', plugin_dir_url( __FILE__ ) );

// Plan quotas: monthly request limits.
define( 'CO_RELAY_QUOTA_PRO',    100 );
define( 'CO_RELAY_QUOTA_AGENCY', 500 );

// Rate limit: seconds between requests per API key.
define( 'CO_RELAY_RATE_LIMIT_SECONDS', 3 );

// ── Autoload ──────────────────────────────────────────────────────────────────

require_once CO_RELAY_DIR . 'includes/class-relay-db.php';
require_once CO_RELAY_DIR . 'includes/class-relay-auth.php';
require_once CO_RELAY_DIR . 'includes/class-relay-quota.php';
require_once CO_RELAY_DIR . 'includes/class-relay-crypto.php';
require_once CO_RELAY_DIR . 'includes/class-openai.php';
require_once CO_RELAY_DIR . 'includes/class-google-calendar.php';
require_once CO_RELAY_DIR . 'includes/class-microsoft-calendar.php';
require_once CO_RELAY_DIR . 'includes/class-freemius-webhook.php';
require_once CO_RELAY_DIR . 'rest-api/process.php';
require_once CO_RELAY_DIR . 'rest-api/register-license.php';
require_once CO_RELAY_DIR . 'rest-api/freemius-webhook.php';
require_once CO_RELAY_DIR . 'rest-api/calendar.php';
require_once CO_RELAY_DIR . 'admin/admin-page.php';

// ── Activation & schema upgrades ─────────────────────────────────────────────

register_activation_hook( __FILE__, [ 'CO_Relay_DB', 'create_tables' ] );

// Run dbDelta automatically after plugin file updates (not just on activation).
add_action( 'plugins_loaded', static function (): void {
	if ( get_option( 'co_relay_db_version' ) !== CO_RELAY_DB_VERSION ) {
		CO_Relay_DB::create_tables();
		update_option( 'co_relay_db_version', CO_RELAY_DB_VERSION );
	}
} );

// ── One-time migration from cf_relay_* → co_relay_* ──────────────────────────

add_action( 'plugins_loaded', 'co_relay_maybe_migrate_from_cf', 1 );

function co_relay_maybe_migrate_from_cf(): void {
	if ( get_option( 'co_relay_migrated_from_cf' ) ) {
		return;
	}

	global $wpdb;

	// Rename tables if old names still exist.
	$old_keys  = $wpdb->prefix . 'cf_relay_keys';
	$new_keys  = $wpdb->prefix . 'co_relay_keys';
	$old_usage = $wpdb->prefix . 'cf_relay_usage';
	$new_usage = $wpdb->prefix . 'co_relay_usage';

	if ( $wpdb->get_var( "SHOW TABLES LIKE '{$old_keys}'" ) === $old_keys ) {
		$wpdb->query( "RENAME TABLE `{$old_keys}` TO `{$new_keys}`" );
	}
	if ( $wpdb->get_var( "SHOW TABLES LIKE '{$old_usage}'" ) === $old_usage ) {
		$wpdb->query( "RENAME TABLE `{$old_usage}` TO `{$new_usage}`" );
	}

	// Migrate options.
	$option_map = [
		'cf_relay_db_version'              => 'co_relay_db_version',
		'cf_relay_openai_key'              => 'co_relay_openai_key',
		'cf_relay_freemius_enabled'        => 'co_relay_freemius_enabled',
		'cf_relay_freemius_secret_key'     => 'co_relay_freemius_secret_key',
		'cf_relay_freemius_product_id'     => 'co_relay_freemius_product_id',
		'cf_relay_freemius_plan_pro_id'    => 'co_relay_freemius_plan_pro_id',
		'cf_relay_freemius_plan_agency_id' => 'co_relay_freemius_plan_agency_id',
	];

	foreach ( $option_map as $old => $new ) {
		$value = get_option( $old, null );
		if ( null !== $value ) {
			update_option( $new, $value, false );
			delete_option( $old );
		}
	}

	update_option( 'co_relay_migrated_from_cf', true );
}

// ── Second-pass migration: copy data when RENAME TABLE was skipped ────────────
// The v1 migration attempted RENAME TABLE, but if the activation hook had
// already created empty co_relay_* tables, MySQL silently rejected the rename
// while the migration flag was still set to done. This v2 pass uses
// INSERT IGNORE ... SELECT to copy any stranded rows from cf_relay_*.

add_action( 'plugins_loaded', 'co_relay_copy_data_from_cf', 2 );

function co_relay_copy_data_from_cf(): void {
	if ( get_option( 'co_relay_migrated_from_cf_v2' ) ) {
		return;
	}

	global $wpdb;

	$old_keys  = $wpdb->prefix . 'cf_relay_keys';
	$new_keys  = $wpdb->prefix . 'co_relay_keys';
	$old_usage = $wpdb->prefix . 'cf_relay_usage';
	$new_usage = $wpdb->prefix . 'co_relay_usage';

	if ( $wpdb->get_var( "SHOW TABLES LIKE '{$old_keys}'" ) === $old_keys ) {
		$wpdb->query( "INSERT IGNORE INTO `{$new_keys}` SELECT * FROM `{$old_keys}`" );
		$wpdb->query( "DROP TABLE IF EXISTS `{$old_keys}`" );
	}

	if ( $wpdb->get_var( "SHOW TABLES LIKE '{$old_usage}'" ) === $old_usage ) {
		$wpdb->query( "INSERT IGNORE INTO `{$new_usage}` SELECT * FROM `{$old_usage}`" );
		$wpdb->query( "DROP TABLE IF EXISTS `{$old_usage}`" );
	}

	update_option( 'co_relay_migrated_from_cf_v2', true );
}

// ── REST API ──────────────────────────────────────────────────────────────────

add_action( 'rest_api_init', 'co_relay_register_routes' );
