<?php
/**
 * Plugin Name:       WP Login Shield
 * Description:       Limits failed login attempts per IP, hides login error details and can turn off XML-RPC.
 * Version:           1.1.0
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            Kazim Ali
 * License:           GPL-2.0-or-later
 * Text Domain:       wp-login-shield
 */

defined( 'ABSPATH' ) || exit;

define( 'WPLS_VERSION', '1.1.0' );
define( 'WPLS_OPTION', 'wpls_settings' );

function wpls_settings() {
	return wp_parse_args( get_option( WPLS_OPTION, array() ), array(
		'max_attempts'   => 5,
		'lockout_mins'   => 20,
		'generic_errors' => 1,
		'disable_xmlrpc' => 1,
		'notify_admin'   => 0,
		'allowlist'      => '',
	) );
}

require_once __DIR__ . '/includes/class-limiter.php';
WPLS_Limiter::init();

if ( is_admin() ) {
	require_once __DIR__ . '/includes/settings.php';
}

/**
 * Don't tell attackers whether the username or the password was wrong.
 */
add_filter( 'login_errors', function ( $error ) {
	if ( ! wpls_settings()['generic_errors'] || false !== strpos( $error, 'wpls-locked' ) ) {
		return $error;
	}
	return '<strong>' . esc_html__( 'Error:', 'wp-login-shield' ) . '</strong> ' . esc_html__( 'The login details are incorrect.', 'wp-login-shield' );
} );

/**
 * XML-RPC is a common brute-force target and most sites don't need it.
 */
add_filter( 'xmlrpc_enabled', function ( $enabled ) {
	return wpls_settings()['disable_xmlrpc'] ? false : $enabled;
} );

add_filter( 'wp_headers', function ( $headers ) {
	if ( wpls_settings()['disable_xmlrpc'] ) {
		unset( $headers['X-Pingback'] );
	}
	return $headers;
} );
