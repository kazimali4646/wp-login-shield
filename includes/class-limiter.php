<?php
/**
 * Per-IP failed login counter with temporary lockout.
 */

defined( 'ABSPATH' ) || exit;

class WPLS_Limiter {

	public static function init() {
		add_action( 'wp_login_failed', array( __CLASS__, 'on_failed' ) );
		add_filter( 'authenticate', array( __CLASS__, 'block_if_locked' ), 30, 1 );
		add_action( 'wp_login', array( __CLASS__, 'on_success' ) );
	}

	/**
	 * Client IP. Only REMOTE_ADDR is trusted by default, because forwarded
	 * headers can be spoofed. Sites behind a proxy or CDN can filter this.
	 */
	public static function ip() {
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		$ip = apply_filters( 'wpls_client_ip', $ip );
		return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '0.0.0.0';
	}

	private static function key( $type, $ip ) {
		return 'wpls_' . $type . '_' . md5( $ip );
	}

	public static function is_allowlisted( $ip ) {
		$list = preg_split( '/[\s,]+/', (string) wpls_settings()['allowlist'], -1, PREG_SPLIT_NO_EMPTY );
		return in_array( $ip, $list, true );
	}

	public static function locked_until( $ip ) {
		return (int) get_transient( self::key( 'lock', $ip ) );
	}

	public static function on_failed( $username ) {
		$ip = self::ip();
		if ( self::is_allowlisted( $ip ) ) {
			return;
		}
		$s     = wpls_settings();
		$count = (int) get_transient( self::key( 'count', $ip ) ) + 1;
		set_transient( self::key( 'count', $ip ), $count, HOUR_IN_SECONDS );

		if ( $count >= (int) $s['max_attempts'] ) {
			$mins  = max( 1, (int) $s['lockout_mins'] );
			$until = time() + $mins * MINUTE_IN_SECONDS;
			set_transient( self::key( 'lock', $ip ), $until, $mins * MINUTE_IN_SECONDS );
			delete_transient( self::key( 'count', $ip ) );
			self::log( $ip, $username );

			if ( $s['notify_admin'] ) {
				wp_mail(
					get_option( 'admin_email' ),
					/* translators: %s: site name */
					sprintf( __( '[%s] Login lockout', 'wp-login-shield' ), wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) ),
					/* translators: 1: IP, 2: username, 3: minutes */
					sprintf( __( "IP %1\$s was locked out after too many failed logins.\nLast username tried: %2\$s\nLockout: %3\$d minutes", 'wp-login-shield' ), $ip, $username, $mins )
				);
			}
		}
	}

	public static function block_if_locked( $user ) {
		$ip    = self::ip();
		$until = self::locked_until( $ip );
		if ( $until && ! self::is_allowlisted( $ip ) ) {
			$mins = max( 1, (int) ceil( ( $until - time() ) / 60 ) );
			return new WP_Error(
				'wpls_locked',
				'<span class="wpls-locked"></span>' . sprintf(
					/* translators: %d: minutes */
					esc_html( _n( 'Too many failed attempts. Try again in %d minute.', 'Too many failed attempts. Try again in %d minutes.', $mins, 'wp-login-shield' ) ),
					$mins
				)
			);
		}
		return $user;
	}

	public static function on_success() {
		delete_transient( self::key( 'count', self::ip() ) );
	}

	/**
	 * Keep the last 100 lockouts for the settings screen.
	 */
	private static function log( $ip, $username ) {
		$log = (array) get_option( 'wpls_log', array() );
		array_unshift( $log, array(
			'time' => time(),
			'ip'   => $ip,
			'user' => sanitize_user( $username ),
		) );
		update_option( 'wpls_log', array_slice( $log, 0, 100 ), false );
	}
}
