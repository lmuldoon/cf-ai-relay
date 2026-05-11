<?php
/**
 * Plugin Name: CF AI Relay
 * Plugin URI:  https://clientflow.io
 * Description: AI relay server for ClientFlow. Holds the OpenAI key, validates API keys, enforces quotas, and proxies requests to OpenAI.
 * Version:     1.0.0
 * Author:      ClientFlow
 * License:     Proprietary
 *
 * This plugin runs on YOUR server (not agency installs).
 * It receives authenticated requests from ClientFlow plugin installs,
 * validates the relay_api_key, checks quotas, calls OpenAI, and returns results.
 */

declare( strict_types=1 );

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'CF_RELAY_VERSION', '1.0.0' );
define( 'CF_RELAY_DB_VERSION', '1.1.0' ); // bumped when schema changes
define( 'CF_RELAY_DIR', plugin_dir_path( __FILE__ ) );
define( 'CF_RELAY_URL', plugin_dir_url( __FILE__ ) );

// Plan quotas: monthly request limits.
define( 'CF_RELAY_QUOTA_PRO',    100 );
define( 'CF_RELAY_QUOTA_AGENCY', 500 );

// Rate limit: seconds between requests per API key.
define( 'CF_RELAY_RATE_LIMIT_SECONDS', 3 );

// ── Autoload ──────────────────────────────────────────────────────────────────

require_once CF_RELAY_DIR . 'includes/class-relay-db.php';
require_once CF_RELAY_DIR . 'includes/class-relay-auth.php';
require_once CF_RELAY_DIR . 'includes/class-relay-quota.php';
require_once CF_RELAY_DIR . 'includes/class-openai.php';
require_once CF_RELAY_DIR . 'includes/class-freemius-webhook.php';
require_once CF_RELAY_DIR . 'rest-api/process.php';
require_once CF_RELAY_DIR . 'rest-api/freemius-webhook.php';
require_once CF_RELAY_DIR . 'admin/admin-page.php';

// ── Activation & schema upgrades ─────────────────────────────────────────────

register_activation_hook( __FILE__, [ 'CF_Relay_DB', 'create_tables' ] );

// Run dbDelta automatically after plugin file updates (not just on activation).
add_action( 'plugins_loaded', static function (): void {
	if ( get_option( 'cf_relay_db_version' ) !== CF_RELAY_DB_VERSION ) {
		CF_Relay_DB::create_tables();
		update_option( 'cf_relay_db_version', CF_RELAY_DB_VERSION );
	}
} );

// ── REST API ──────────────────────────────────────────────────────────────────

add_action( 'rest_api_init', 'cf_relay_register_routes' );
