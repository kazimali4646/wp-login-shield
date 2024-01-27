<?php
/**
 * Settings → Login Shield.
 */

defined( 'ABSPATH' ) || exit;

add_action( 'admin_menu', function () {
	add_options_page( 'Login Shield', 'Login Shield', 'manage_options', 'wp-login-shield', 'wpls_render_settings' );
} );

add_action( 'admin_init', function () {
	register_setting( 'wpls', WPLS_OPTION, array(
		'type'              => 'array',
		'sanitize_callback' => function ( $in ) {
			$ips = preg_split( '/[\s,]+/', (string) ( $in['allowlist'] ?? '' ), -1, PREG_SPLIT_NO_EMPTY );
			$ips = array_filter( $ips, function ( $ip ) {
				return filter_var( $ip, FILTER_VALIDATE_IP );
			} );
			return array(
				'max_attempts'   => min( 50, max( 1, absint( $in['max_attempts'] ?? 5 ) ) ),
				'lockout_mins'   => min( 1440, max( 1, absint( $in['lockout_mins'] ?? 20 ) ) ),
				'generic_errors' => empty( $in['generic_errors'] ) ? 0 : 1,
				'disable_xmlrpc' => empty( $in['disable_xmlrpc'] ) ? 0 : 1,
				'notify_admin'   => empty( $in['notify_admin'] ) ? 0 : 1,
				'allowlist'      => implode( "\n", $ips ),
			);
		},
	) );
} );

function wpls_render_settings() {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}
	$s   = wpls_settings();
	$n   = esc_attr( WPLS_OPTION );
	$log = array_slice( (array) get_option( 'wpls_log', array() ), 0, 20 );
	?>
	<div class="wrap">
		<h1>Login Shield</h1>
		<form method="post" action="options.php">
			<?php settings_fields( 'wpls' ); ?>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><label for="wpls-max">Failed attempts before lockout</label></th>
					<td><input id="wpls-max" type="number" min="1" max="50" name="<?php echo $n; ?>[max_attempts]" value="<?php echo (int) $s['max_attempts']; ?>" class="small-text"></td>
				</tr>
				<tr>
					<th scope="row"><label for="wpls-mins">Lockout length (minutes)</label></th>
					<td><input id="wpls-mins" type="number" min="1" max="1440" name="<?php echo $n; ?>[lockout_mins]" value="<?php echo (int) $s['lockout_mins']; ?>" class="small-text"></td>
				</tr>
				<tr>
					<th scope="row">Hardening</th>
					<td>
						<label style="display:block"><input type="checkbox" name="<?php echo $n; ?>[generic_errors]" value="1" <?php checked( $s['generic_errors'] ); ?>> Use one generic login error message</label>
						<label style="display:block"><input type="checkbox" name="<?php echo $n; ?>[disable_xmlrpc]" value="1" <?php checked( $s['disable_xmlrpc'] ); ?>> Disable XML-RPC</label>
						<label style="display:block"><input type="checkbox" name="<?php echo $n; ?>[notify_admin]" value="1" <?php checked( $s['notify_admin'] ); ?>> Email the admin on each lockout</label>
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="wpls-allow">Never lock out these IPs</label></th>
					<td>
						<textarea id="wpls-allow" name="<?php echo $n; ?>[allowlist]" rows="4" class="regular-text code"><?php echo esc_textarea( $s['allowlist'] ); ?></textarea>
						<p class="description">One per line. Your current IP: <code><?php echo esc_html( WPLS_Limiter::ip() ); ?></code></p>
					</td>
				</tr>
			</table>
			<?php submit_button(); ?>
		</form>

		<h2>Recent lockouts</h2>
		<table class="widefat striped" style="max-width:720px">
			<thead><tr><th>When</th><th>IP</th><th>Username tried</th></tr></thead>
			<tbody>
			<?php if ( ! $log ) : ?>
				<tr><td colspan="3">None yet.</td></tr>
			<?php endif; ?>
			<?php foreach ( $log as $row ) : ?>
				<tr>
					<td><?php echo esc_html( human_time_diff( $row['time'] ) . ' ago' ); ?></td>
					<td><code><?php echo esc_html( $row['ip'] ); ?></code></td>
					<td><?php echo esc_html( $row['user'] ); ?></td>
				</tr>
			<?php endforeach; ?>
			</tbody>
		</table>
	</div>
	<?php
}
