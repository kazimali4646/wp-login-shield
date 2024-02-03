<?php
defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

delete_option( 'wpls_settings' );
delete_option( 'wpls_log' );
