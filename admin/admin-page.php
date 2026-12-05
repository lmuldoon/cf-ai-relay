<?php
/**
 * CO AI Relay — Admin page (Settings → CO AI Relay).
 *
 * Features:
 *   - Enter/update the OpenAI API key
 *   - Freemius integration settings (webhook endpoint, plan mapping)
 *   - Add manual API keys for testing (generates UUID, stores SHA-256 hash)
 *   - View all keys with source (Manual/Freemius), plan, usage, active status
 *   - Revoke/delete manual keys; Freemius keys are managed by webhooks
 */

declare( strict_types=1 );

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// ── Register menu ─────────────────────────────────────────────────────────────

add_action( 'admin_menu', static function (): void {
	add_options_page(
		'CO AI Relay',
		'CO AI Relay',
		'manage_options',
		'co-ai-relay',
		'co_relay_admin_page'
	);
} );

// ── Handle form submissions ───────────────────────────────────────────────────

add_action( 'admin_init', static function (): void {
	if ( ! isset( $_POST['co_relay_nonce'] ) ) {
		return;
	}

	if ( ! check_admin_referer( 'co_relay_admin', 'co_relay_nonce' ) ) {
		wp_die( 'Security check failed.' );
	}

	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( 'Insufficient permissions.' );
	}

	$action = sanitize_key( $_POST['co_relay_action'] ?? '' );

	switch ( $action ) {
		case 'save_openai_key':
			update_option( 'co_relay_openai_key', sanitize_text_field( $_POST['co_relay_openai_key'] ?? '' ), false );
			break;

		case 'save_calendar_settings':
			update_option( 'co_relay_google_client_id',        sanitize_text_field( $_POST['co_relay_google_client_id'] ?? '' ) );
			update_option( 'co_relay_google_client_secret',    sanitize_text_field( $_POST['co_relay_google_client_secret'] ?? '' ), false );
			update_option( 'co_relay_microsoft_client_id',     sanitize_text_field( $_POST['co_relay_microsoft_client_id'] ?? '' ) );
			update_option( 'co_relay_microsoft_client_secret', sanitize_text_field( $_POST['co_relay_microsoft_client_secret'] ?? '' ), false );
			break;

		case 'save_freemius_settings':
			update_option( 'co_relay_freemius_enabled',        ! empty( $_POST['co_relay_freemius_enabled'] ) );
			update_option( 'co_relay_freemius_product_id',     absint( $_POST['co_relay_freemius_product_id'] ?? 0 ) );
			update_option( 'co_relay_freemius_secret_key',     sanitize_text_field( $_POST['co_relay_freemius_secret_key'] ?? '' ), false );
			update_option( 'co_relay_freemius_api_token',      sanitize_text_field( $_POST['co_relay_freemius_api_token'] ?? '' ), false );
			update_option( 'co_relay_freemius_plan_pro_id',    absint( $_POST['co_relay_freemius_plan_pro_id'] ?? 0 ) );
			update_option( 'co_relay_freemius_plan_agency_id', absint( $_POST['co_relay_freemius_plan_agency_id'] ?? 0 ) );
			break;

		case 'add_key':
			$label   = sanitize_text_field( $_POST['new_key_label'] ?? '' );
			$plan    = in_array( $_POST['new_key_plan'] ?? '', [ 'pro', 'agency' ], true )
				? sanitize_key( $_POST['new_key_plan'] )
				: 'pro';
			$raw_key = wp_generate_uuid4();
			CO_Relay_DB::add_key( $raw_key, $plan, $label );
			set_transient( 'co_relay_new_key_' . get_current_user_id(), $raw_key, 60 );
			break;

		case 'toggle_key':
			$id     = (int) ( $_POST['key_id'] ?? 0 );
			$active = (bool) ( $_POST['key_active'] ?? 0 );
			CO_Relay_DB::set_key_active( $id, ! $active );
			break;

		case 'delete_key':
			$id = (int) ( $_POST['key_id'] ?? 0 );
			CO_Relay_DB::delete_key( $id );
			break;
	}

	wp_redirect( admin_url( 'options-general.php?page=co-ai-relay&updated=1' ) );
	exit;
} );

// ── Render page ───────────────────────────────────────────────────────────────

function co_relay_admin_page(): void {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}

	$keys        = CO_Relay_DB::get_all_keys();
	$usage       = CO_Relay_DB::get_usage_this_month();
	$usage_map   = array_column( $usage, null, 'api_key_hash' );
	$openai_key  = get_option( 'co_relay_openai_key', '' );
	$new_raw_key = get_transient( 'co_relay_new_key_' . get_current_user_id() );

	// Freemius settings.
	$fs_enabled    = (bool) get_option( 'co_relay_freemius_enabled', false );
	$fs_product_id = (int) get_option( 'co_relay_freemius_product_id', 0 );
	$fs_secret_key = get_option( 'co_relay_freemius_secret_key', '' );
	$fs_api_token  = get_option( 'co_relay_freemius_api_token', '' );
	$fs_plan_pro   = (int) get_option( 'co_relay_freemius_plan_pro_id', 0 );
	$fs_plan_agency = (int) get_option( 'co_relay_freemius_plan_agency_id', 0 );
	$fs_webhook_url = rest_url( 'co-relay/v1/freemius-webhook' );

	// Calendar Sync OAuth.
	$google_client_id        = get_option( 'co_relay_google_client_id', '' );
	$google_client_secret    = get_option( 'co_relay_google_client_secret', '' );
	$microsoft_client_id     = get_option( 'co_relay_microsoft_client_id', '' );
	$microsoft_client_secret = get_option( 'co_relay_microsoft_client_secret', '' );
	$google_redirect_uri     = rest_url( 'co-relay/v1/calendar/google/callback' );
	$microsoft_redirect_uri  = rest_url( 'co-relay/v1/calendar/microsoft/callback' );

	if ( $new_raw_key ) {
		delete_transient( 'co_relay_new_key_' . get_current_user_id() );
	}

	$month = gmdate( 'F Y' );
	?>
	<div class="wrap">
		<h1>CO AI Relay</h1>

		<?php if ( isset( $_GET['updated'] ) ) : ?>
			<div class="notice notice-success is-dismissible"><p>Settings saved.</p></div>
		<?php endif; ?>

		<?php if ( $new_raw_key ) : ?>
			<div class="notice notice-warning">
				<p><strong>New manual key generated — copy it now, it will not be shown again:</strong></p>
				<p style="font-family:monospace;font-size:14px;user-select:all;"><?php echo esc_html( $new_raw_key ); ?></p>
				<p>Paste this into Client Octopus → Settings → AI on the agency's WordPress site.</p>
			</div>
		<?php endif; ?>

		<!-- OpenAI Key -->
		<h2>OpenAI API Key</h2>
		<form method="post">
			<?php wp_nonce_field( 'co_relay_admin', 'co_relay_nonce' ); ?>
			<input type="hidden" name="co_relay_action" value="save_openai_key">
			<table class="form-table">
				<tr>
					<th><label for="co_relay_openai_key">API Key</label></th>
					<td>
						<input type="password" id="co_relay_openai_key" name="co_relay_openai_key"
							value="<?php echo esc_attr( $openai_key ); ?>"
							class="regular-text" autocomplete="new-password">
						<p class="description">Stored in wp_options (no autoload). Never exposed to agency installs.</p>
					</td>
				</tr>
			</table>
			<?php submit_button( 'Save API Key' ); ?>
		</form>

		<hr>

		<!-- Calendar Sync OAuth -->
		<h2>Calendar Sync — Google &amp; Microsoft OAuth</h2>
		<p>
			One OAuth app per provider, shared across every Client Octopus install — agencies never see these
			credentials, only their own <code>relay_api_key</code> (same trust model as the OpenAI key above).
		</p>
		<?php if ( ! defined( 'CO_RELAY_CRYPTO_KEY' ) ) : ?>
			<div class="notice notice-warning inline">
				<p>
					<strong>CO_RELAY_CRYPTO_KEY is not set.</strong>
					Every connected agency's Google/Microsoft calendar tokens are currently encrypted using a fallback
					key derived from this site's own WordPress auth salt — if that salt is ever regenerated (a routine
					WP security-key rotation, or a site migration), every stored token becomes unreadable at once and
					every connected agency will need to reconnect. Add a dedicated, stable secret to this site's
					<code>wp-config.php</code> to avoid that:
				</p>
				<p><code>define( 'CO_RELAY_CRYPTO_KEY', '<?php echo esc_html( wp_generate_password( 64, false ) ); ?>' );</code></p>
				<p>Copy that line in now — it's freshly generated and won't be shown again after you leave this page.</p>
			</div>
		<?php endif; ?>
		<form method="post">
			<?php wp_nonce_field( 'co_relay_admin', 'co_relay_nonce' ); ?>
			<input type="hidden" name="co_relay_action" value="save_calendar_settings">
			<table class="form-table">
				<tr>
					<th colspan="2"><strong>Google</strong></th>
				</tr>
				<tr>
					<th><label for="co_relay_google_client_id">Client ID</label></th>
					<td><input type="text" id="co_relay_google_client_id" name="co_relay_google_client_id" value="<?php echo esc_attr( $google_client_id ); ?>" class="regular-text"></td>
				</tr>
				<tr>
					<th><label for="co_relay_google_client_secret">Client Secret</label></th>
					<td><input type="password" id="co_relay_google_client_secret" name="co_relay_google_client_secret" value="<?php echo esc_attr( $google_client_secret ); ?>" class="regular-text" autocomplete="new-password"></td>
				</tr>
				<tr>
					<th>Authorized redirect URI</th>
					<td>
						<input type="text" class="regular-text" value="<?php echo esc_url( $google_redirect_uri ); ?>" readonly style="background:#f9f9f9;color:#555;font-family:monospace;font-size:12px;">
						<p class="description">Set this exact URI in Google Cloud Console → Credentials → your OAuth client → Authorized redirect URIs.</p>
					</td>
				</tr>
				<tr>
					<th colspan="2"><strong>Microsoft 365 / Outlook</strong></th>
				</tr>
				<tr>
					<th><label for="co_relay_microsoft_client_id">Application (client) ID</label></th>
					<td><input type="text" id="co_relay_microsoft_client_id" name="co_relay_microsoft_client_id" value="<?php echo esc_attr( $microsoft_client_id ); ?>" class="regular-text"></td>
				</tr>
				<tr>
					<th><label for="co_relay_microsoft_client_secret">Client Secret</label></th>
					<td><input type="password" id="co_relay_microsoft_client_secret" name="co_relay_microsoft_client_secret" value="<?php echo esc_attr( $microsoft_client_secret ); ?>" class="regular-text" autocomplete="new-password"></td>
				</tr>
				<tr>
					<th>Redirect URI</th>
					<td>
						<input type="text" class="regular-text" value="<?php echo esc_url( $microsoft_redirect_uri ); ?>" readonly style="background:#f9f9f9;color:#555;font-family:monospace;font-size:12px;">
						<p class="description">Set this exact URI in Microsoft Entra → App registrations → your app → Authentication → Web redirect URIs.</p>
					</td>
				</tr>
			</table>
			<?php submit_button( 'Save Calendar Sync Settings' ); ?>
		</form>

		<hr>

		<!-- Freemius Integration -->
		<h2>Freemius Integration</h2>
		<p>
			When enabled, Freemius will send webhook events to this server whenever a license is purchased,
			cancelled, or upgraded. License keys are stored automatically — no manual key generation needed.
		</p>
		<form method="post">
			<?php wp_nonce_field( 'co_relay_admin', 'co_relay_nonce' ); ?>
			<input type="hidden" name="co_relay_action" value="save_freemius_settings">
			<table class="form-table">
				<tr>
					<th><label for="co_relay_freemius_enabled">Enable</label></th>
					<td>
						<label>
							<input type="checkbox" id="co_relay_freemius_enabled"
								name="co_relay_freemius_enabled" value="1"
								<?php checked( $fs_enabled ); ?>>
							Enable Freemius webhook integration
						</label>
					</td>
				</tr>
				<tr>
					<th><label for="co_relay_freemius_product_id">Product ID</label></th>
					<td>
						<input type="number" id="co_relay_freemius_product_id"
							name="co_relay_freemius_product_id"
							value="<?php echo esc_attr( $fs_product_id ?: '' ); ?>"
							class="small-text" placeholder="e.g. 12345">
						<p class="description">Found in your Freemius Developer Dashboard → Products.</p>
					</td>
				</tr>
				<tr>
					<th><label for="co_relay_freemius_secret_key">Product Secret Key</label></th>
					<td>
						<input type="password" id="co_relay_freemius_secret_key"
							name="co_relay_freemius_secret_key"
							value="<?php echo esc_attr( $fs_secret_key ); ?>"
							class="regular-text" autocomplete="new-password">
						<p class="description">
							Used to verify incoming webhook signatures (HMAC-SHA256).
							Found in your <strong>Freemius Developer Dashboard → [your product] → Settings → Secret Key</strong>.
							This is the product-level secret key, not your developer account key.
						</p>
					</td>
				</tr>
				<tr>
					<th><label for="co_relay_freemius_api_token">API Bearer Token</label></th>
					<td>
						<input type="password" id="co_relay_freemius_api_token"
							name="co_relay_freemius_api_token"
							value="<?php echo esc_attr( $fs_api_token ); ?>"
							class="regular-text" autocomplete="new-password">
						<p class="description">
							Used to independently verify licenses submitted by sites via the self-registration endpoint
							(protects against forged license keys). Found in your
							<strong>Freemius Developer Dashboard → [your product] → Settings → API &amp; Keys → API Bearer Authorization Token</strong>.
						</p>
					</td>
				</tr>
				<tr>
					<th>Plan Mapping</th>
					<td>
						<table>
							<tr>
								<td style="padding:0 12px 8px 0;">
									<label for="co_relay_freemius_plan_pro_id"><strong>Pro plan ID</strong></label><br>
									<input type="number" id="co_relay_freemius_plan_pro_id"
										name="co_relay_freemius_plan_pro_id"
										value="<?php echo esc_attr( $fs_plan_pro ?: '' ); ?>"
										class="small-text" placeholder="Freemius plan ID">
								</td>
								<td style="padding:0 0 8px 0;">
									<label for="co_relay_freemius_plan_agency_id"><strong>Agency plan ID</strong></label><br>
									<input type="number" id="co_relay_freemius_plan_agency_id"
										name="co_relay_freemius_plan_agency_id"
										value="<?php echo esc_attr( $fs_plan_agency ?: '' ); ?>"
										class="small-text" placeholder="Freemius plan ID">
								</td>
							</tr>
						</table>
						<p class="description">
							The numeric Freemius plan IDs for each tier. Found in Freemius → Products → Plans.
							Pro = <?php echo CO_RELAY_QUOTA_PRO; ?> req/month.
							Agency = <?php echo CO_RELAY_QUOTA_AGENCY; ?> req/month.
							Any unmatched plan ID defaults to Pro.
						</p>
					</td>
				</tr>
				<tr>
					<th>Webhook URL</th>
					<td>
						<div style="display:flex;gap:8px;align-items:center;">
							<input type="text" class="regular-text"
								value="<?php echo esc_url( $fs_webhook_url ); ?>" readonly
								style="background:#f9f9f9;color:#555;font-family:monospace;font-size:12px;">
							<button type="button" class="button"
								onclick="navigator.clipboard.writeText('<?php echo esc_js( $fs_webhook_url ); ?>').then(()=>this.textContent='Copied!').catch(()=>{})">
								Copy
							</button>
						</div>
						<p class="description">
							Add this URL in Freemius → Developer Dashboard → Webhooks.
							Subscribe to: <code>license.created</code>, <code>license.activated</code>,
							<code>subscription.created</code>, <code>subscription.cancelled</code>,
							<code>license.expired</code>, <code>license.cancelled</code>,
							<code>license.deactivated</code>, <code>install.plan.changed</code>,
							<code>install.plan.downgraded</code>.
						</p>
					</td>
				</tr>
			</table>
			<?php submit_button( 'Save Freemius Settings' ); ?>
		</form>

		<hr>

		<!-- Add Manual Key (for testing) -->
		<h2>Add Manual Key <small style="font-size:13px;font-weight:400;color:#888;">(for testing / special cases)</small></h2>
		<p>With Freemius enabled, keys are created automatically via webhooks. Use manual keys for local development or one-off exceptions.</p>
		<form method="post">
			<?php wp_nonce_field( 'co_relay_admin', 'co_relay_nonce' ); ?>
			<input type="hidden" name="co_relay_action" value="add_key">
			<table class="form-table">
				<tr>
					<th><label for="new_key_label">Label</label></th>
					<td>
						<input type="text" id="new_key_label" name="new_key_label"
							placeholder="e.g. Local dev" class="regular-text">
					</td>
				</tr>
				<tr>
					<th><label for="new_key_plan">Plan</label></th>
					<td>
						<select id="new_key_plan" name="new_key_plan">
							<option value="pro">Pro (<?php echo CO_RELAY_QUOTA_PRO; ?> req/month)</option>
							<option value="agency">Agency (<?php echo CO_RELAY_QUOTA_AGENCY; ?> req/month)</option>
						</select>
					</td>
				</tr>
			</table>
			<?php submit_button( 'Generate Manual Key' ); ?>
		</form>

		<hr>

		<!-- Key list -->
		<h2>Registered Keys — <?php echo esc_html( $month ); ?></h2>
		<?php if ( empty( $keys ) ) : ?>
			<p>No keys registered yet.</p>
		<?php else : ?>
			<table class="widefat striped">
				<thead>
					<tr>
						<th>Label / Email</th>
						<th>Source</th>
						<th>Plan</th>
						<th>Key hash (first 12)</th>
						<th>Requests this month</th>
						<th>Tokens this month</th>
						<th>Last request</th>
						<th>Status</th>
						<th>Actions</th>
					</tr>
				</thead>
				<tbody>
					<?php foreach ( $keys as $key ) :
						$usage_row   = $usage_map[ $key['api_key_hash'] ] ?? null;
						$count       = $usage_row ? (int) $usage_row['request_count'] : 0;
						$tokens      = $usage_row ? number_format( (int) $usage_row['tokens_used'] ) : '—';
						$last        = $usage_row ? esc_html( $usage_row['last_request'] ) : '—';
						$limit       = 'agency' === $key['plan'] ? CO_RELAY_QUOTA_AGENCY : CO_RELAY_QUOTA_PRO;
						$active      = (bool) $key['active'];
						$is_freemius = ( $key['source'] ?? 'manual' ) === 'freemius';
						$label       = $key['label'] ?: ( $key['freemius_user_email'] ?? '—' );
					?>
					<tr>
						<td>
							<?php echo esc_html( $label ); ?>
							<?php if ( $is_freemius && ! empty( $key['freemius_user_email'] ) && $key['freemius_user_email'] !== $label ) : ?>
								<br><small style="color:#888;"><?php echo esc_html( $key['freemius_user_email'] ); ?></small>
							<?php endif; ?>
						</td>
						<td>
							<?php if ( $is_freemius ) : ?>
								<span style="display:inline-block;padding:2px 8px;background:#e8f5e9;color:#2e7d32;border-radius:4px;font-size:11px;font-weight:600;">Freemius</span>
							<?php else : ?>
								<span style="display:inline-block;padding:2px 8px;background:#f3f4f6;color:#6b7280;border-radius:4px;font-size:11px;font-weight:600;">Manual</span>
							<?php endif; ?>
						</td>
						<td><?php echo esc_html( ucfirst( $key['plan'] ) ); ?></td>
						<td><code><?php echo esc_html( substr( $key['api_key_hash'], 0, 12 ) ); ?>…</code></td>
						<td><?php echo esc_html( $count . ' / ' . $limit ); ?></td>
						<td><?php echo esc_html( $tokens ); ?></td>
						<td><?php echo esc_html( $last ); ?></td>
						<td><?php echo $active ? '<span style="color:green">Active</span>' : '<span style="color:#999">Revoked</span>'; ?></td>
						<td>
							<form method="post" style="display:inline">
								<?php wp_nonce_field( 'co_relay_admin', 'co_relay_nonce' ); ?>
								<input type="hidden" name="co_relay_action" value="toggle_key">
								<input type="hidden" name="key_id" value="<?php echo (int) $key['id']; ?>">
								<input type="hidden" name="key_active" value="<?php echo $active ? 1 : 0; ?>">
								<button type="submit" class="button button-small">
									<?php echo $active ? 'Revoke' : 'Reinstate'; ?>
								</button>
							</form>
							<?php if ( ! $is_freemius ) : ?>
								<form method="post" style="display:inline;margin-left:4px"
									onsubmit="return confirm('Delete this key? This cannot be undone.')">
									<?php wp_nonce_field( 'co_relay_admin', 'co_relay_nonce' ); ?>
									<input type="hidden" name="co_relay_action" value="delete_key">
									<input type="hidden" name="key_id" value="<?php echo (int) $key['id']; ?>">
									<button type="submit" class="button button-small button-link-delete">Delete</button>
								</form>
							<?php else : ?>
								<small style="color:#888;margin-left:6px;">Managed by Freemius</small>
							<?php endif; ?>
						</td>
					</tr>
					<?php endforeach; ?>
				</tbody>
			</table>
		<?php endif; ?>
	</div>
	<?php
}
