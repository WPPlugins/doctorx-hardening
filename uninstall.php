<?php
/**
 * Removing DoctorX Hardening deletes its settings (with the sign-in guard's, the paused and banned addresses and
 * the sealed Cloudflare token), the date kept for security.txt, its daily
 * job, the content policy reports (each day's counts and the settings), its activity record (table and settings; Simple History's own tables are never touched), and everything kept for two-step sign-in on every account (the encrypted keys and the
 * backup codes), the sign-in extras and security mails (0.20.0: their settings, the kept reCAPTCHA keys, each account's
 * remembered devices and marks). Signing in then takes only the password again. On a multisite network this
 * is done for every site of it.
 *
 * @package DoctorX_Hardening
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

require_once __DIR__ . '/includes/site-gone.php';

require_once __DIR__ . '/includes/class-doctorx-hardening-firewall.php';
require_once __DIR__ . '/includes/class-doctorx-hardening-firewall-feed.php';

/** One site's own settings, jobs and short-lived notes. */
function doctorx_hardening_uninstall_site() {
	global $wpdb;
	// 0.9.0 review 1: the answers of the trusted names' lookups, kept 10 minutes for the network.
	$doctorx_hardening_tn = get_option( 'doctorx_hardening_trusted_names', array() );
	foreach ( array_keys( is_array( $doctorx_hardening_tn ) ? $doctorx_hardening_tn : array() ) as $doctorx_hardening_tn_name ) {
		delete_site_transient( 'drxh_tn_' . md5( (string) $doctorx_hardening_tn_name ) );
	}
	// 0.15.2: and the answer for this site's own host name, looked up beside them.
	delete_site_transient( 'drxh_tn_' . md5( strtolower( (string) wp_parse_url( (string) get_option( 'home' ), PHP_URL_HOST ) ) ) );
	// 0.11.0: the content policy reports, one row per day, and their list of days.
	$doctorx_hardening_csp_days = get_option( 'doctorx_hardening_csp_days', array() );
	foreach ( is_array( $doctorx_hardening_csp_days ) ? $doctorx_hardening_csp_days : array() as $doctorx_hardening_csp_day ) {
		if ( is_string( $doctorx_hardening_csp_day ) && preg_match( '/^\d{8}$/', $doctorx_hardening_csp_day ) ) {
			delete_option( 'doctorx_hardening_csp_day_' . $doctorx_hardening_csp_day );
		}
	}
	foreach ( array( 'doctorx_hardening', 'doctorx_hardening_security_txt', 'doctorx_hardening_two_step_key', 'doctorx_hardening_two_step_telling', 'doctorx_hardening_seen_030', 'doctorx_hardening_guard', 'doctorx_hardening_locks', 'doctorx_hardening_bans', 'doctorx_hardening_probe_hits', 'doctorx_hardening_cf', 'doctorx_hardening_cf_seen', 'doctorx_hardening_names', 'doctorx_hardening_trusted_names', 'doctorx_hardening_self_check', 'doctorx_hardening_self_check_lock', 'doctorx_hardening_media_trees', 'doctorx_hardening_media_trees_undo', 'doctorx_hardening_media_trees_files', 'doctorx_hardening_csp', 'doctorx_hardening_csp_days', 'doctorx_hardening_csp_lock', 'doctorx_hardening_csp_lock_at', 'doctorx_hardening_down', 'doctorx_hardening_down_network', 'doctorx_hardening_cf_ranges', 'doctorx_hardening_wl_unnamed', 'doctorx_hardening_any404', 'doctorx_hardening_any404_lk', 'doctorx_hardening_bans_sent', 'doctorx_hardening_wave_last', 'doctorx_hardening_wave_last_lk', 'doctorx_hardening_wave_history', 'doctorx_hardening_wave_mailed', 'doctorx_hardening_wave_mailed_lk', 'doctorx_hardening_login', 'doctorx_hardening_notify', 'doctorx_hardening_notify_flood', 'doctorx_hardening_notify_counts', 'doctorx_hardening_notify_week' ) as $option ) {
		delete_option( $option );
	}
	// 0.16.0: the 16 rows of the "many addresses at once" counts.
	for ( $doctorx_hardening_wave_i = 0; $doctorx_hardening_wave_i < 16; $doctorx_hardening_wave_i++ ) {
		delete_option( 'doctorx_hardening_wave_' . $doctorx_hardening_wave_i );
		delete_option( 'doctorx_hardening_wave_' . $doctorx_hardening_wave_i . '_lk' );
	}
	wp_unschedule_hook( 'doctorx_hardening_wave_mail' ); // Every waiting mail, whatever window it names.
	wp_clear_scheduled_hook( 'doctorx_hardening_send_bans' );
	// 0.15.0: where visitors come from: each day's counts, their list, the settings and the city database file.
	$doctorx_hardening_pl_days = get_option( 'doctorx_hardening_places_days', array() );
	foreach ( is_array( $doctorx_hardening_pl_days ) ? $doctorx_hardening_pl_days : array() as $doctorx_hardening_pl_day ) {
		if ( is_string( $doctorx_hardening_pl_day ) && preg_match( '/^\d{8}$/', $doctorx_hardening_pl_day ) ) {
			delete_option( 'doctorx_hardening_places_day_' . $doctorx_hardening_pl_day );
		}
	}
	delete_option( 'doctorx_hardening_places_days' );
	delete_option( 'doctorx_hardening_places' );
	delete_option( 'doctorx_hardening_places_free' );
	delete_option( 'doctorx_hardening_places_held' );
	$doctorx_hardening_pl_up  = wp_upload_dir( null, false );
	$doctorx_hardening_pl_dir = trailingslashit( $doctorx_hardening_pl_up['basedir'] ) . 'doctorx-hardening-places';
	if ( is_dir( $doctorx_hardening_pl_dir ) ) {
		foreach ( array_merge( (array) glob( $doctorx_hardening_pl_dir . '/dbip-city-lite-*.mmdb' ), array( $doctorx_hardening_pl_dir . '/.htaccess', $doctorx_hardening_pl_dir . '/index.php' ) ) as $doctorx_hardening_pl_file ) {
			if ( is_string( $doctorx_hardening_pl_file ) && file_exists( $doctorx_hardening_pl_file ) ) {
				wp_delete_file( $doctorx_hardening_pl_file );
			}
		}
		if ( ! class_exists( 'WP_Filesystem_Direct', false ) ) {
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-base.php';
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';
		}
		$doctorx_hardening_pl_fs = new WP_Filesystem_Direct( null );
		$doctorx_hardening_pl_fs->rmdir( $doctorx_hardening_pl_dir );
	}
	// Review 2: a temporary download that a cut-off download left, once it is an hour old.
	foreach ( (array) glob( get_temp_dir() . 'dbip-city-lite-*.tmp' ) as $doctorx_hardening_pl_file ) {
		if ( is_string( $doctorx_hardening_pl_file ) && is_file( $doctorx_hardening_pl_file ) && time() - (int) filemtime( $doctorx_hardening_pl_file ) > HOUR_IN_SECONDS ) {
			wp_delete_file( $doctorx_hardening_pl_file );
		}
	}
	// The security scan: its settings, what it found, what was ignored, the alerts it sent, its jobs, and the copies kept
	// of restored files.
	foreach ( array( 'doctorx_hardening_scan', 'doctorx_hardening_scan_state', 'doctorx_hardening_scan_issues', 'doctorx_hardening_scan_ignored', 'doctorx_hardening_scan_admins', 'doctorx_hardening_scan_seen', 'doctorx_hardening_scan_lock', 'doctorx_hardening_scan_lock_take', 'doctorx_hardening_scan_gate.lock', 'doctorx_hardening_scan_stopped', 'doctorx_hardening_scan_failed', 'doctorx_hardening_scan_told' ) as $option ) {
		delete_option( $option );
	}
	wp_unschedule_hook( 'doctorx_hardening_scan_daily' ); // The daily start, and one put off while a stopped scan's step ended.
	wp_clear_scheduled_hook( 'doctorx_hardening_scan_step' );
	wp_clear_scheduled_hook( 'doctorx_hardening_scan_tell' ); // Alerts to send again (see DoctorX_Hardening_Scan::tell()).
	$doctorx_hardening_scan_up  = wp_upload_dir( null, false );
	$doctorx_hardening_scan_dir = trailingslashit( $doctorx_hardening_scan_up['basedir'] ) . 'doctorx-hardening-scan';
	if ( is_dir( $doctorx_hardening_scan_dir ) ) {
		if ( ! class_exists( 'WP_Filesystem_Direct', false ) ) {
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-base.php';
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';
		}
		$doctorx_hardening_scan_fs = new WP_Filesystem_Direct( null );
		$doctorx_hardening_scan_fs->rmdir( $doctorx_hardening_scan_dir, true );
	}
	// 0.13.0: the site's down page file.
	$doctorx_hardening_up   = wp_upload_dir( null, false );
	$doctorx_hardening_down = trailingslashit( $doctorx_hardening_up['basedir'] ) . 'doctorx-hardening-down.html';
	if ( file_exists( $doctorx_hardening_down ) ) {
		wp_delete_file( $doctorx_hardening_down );
	}
	wp_clear_scheduled_hook( 'doctorx_hardening_daily' );
	wp_clear_scheduled_hook( 'doctorx_hardening_trusted_names' ); // 0.9.0: the lookup of host names on the trusted list.
	// 0.20.0: the firewall's five-minute work, and the DROP list with its daily fetch.
	wp_clear_scheduled_hook( DoctorX_Hardening_Firewall::TICK );
	wp_clear_scheduled_hook( DoctorX_Hardening_Firewall_Feed::HOOK );
	wp_clear_scheduled_hook( 'doctorx_hardening_drop_fetch' );
	delete_option( 'doctorx_hardening_drop' );
	delete_option( 'doctorx_hardening_drop_data' );
	delete_option( 'doctorx_hardening_fw_trimmed' ); // The weekly count of refused requests the firewall log trimmed.
	// Lines the button added to Wordfence's list stay: they are Wordfence's setting now, to change in Wordfence.
	// The activity record: its table, settings and job.
	foreach ( array( 'doctorx_hardening_activity', 'doctorx_hardening_activity_db', 'doctorx_hardening_activity_updates_seen', 'doctorx_hardening_activity_health', 'doctorx_hardening_activity_report_week', 'doctorx_hardening_activity_file_key', 'doctorx_hardening_activity_core_files', 'doctorx_hardening_activity_secrets', 'doctorx_hardening_activity_forward_status', 'doctorx_hardening_activity_alert_state', 'doctorx_hardening_activity_failed_skipped', 'doctorx_hardening_activity_feed_moved' ) as $option ) {
		delete_option( $option );
	}
	wp_clear_scheduled_hook( 'doctorx_hardening_activity_daily' );
	wp_clear_scheduled_hook( 'doctorx_hardening_activity_purge_more' );
	wp_clear_scheduled_hook( 'doctorx_hardening_activity_forward_retry' );
	$up = wp_upload_dir( null, false );
	$dir = trailingslashit( $up['basedir'] ) . 'drxh-activity-logs/';
	foreach ( array_merge( (array) glob( $dir . '*.log' ), array( $dir . '.htaccess', $dir . 'index.php' ) ) as $f ) {
		if ( is_string( $f ) && file_exists( $f ) ) {
			wp_delete_file( $f );
		}
	}
	@rmdir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions
	doctorx_hardening_site_tables(); // The activity record (includes/site-gone.php).
	// Sign-ins that were waiting for a code, notes waiting to be shown, and the activity record's short-lived lists.
	$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s", $wpdb->esc_like( '_transient_drxh_2fa_' ) . '%', $wpdb->esc_like( '_transient_timeout_drxh_2fa_' ) . '%', $wpdb->esc_like( '_transient_doctorx_hardening_' ) . '%', $wpdb->esc_like( '_transient_timeout_doctorx_hardening_' ) . '%', $wpdb->esc_like( '_transient_drxh_activity_' ) . '%', $wpdb->esc_like( '_transient_timeout_drxh_activity_' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	// 0.6.0: the sign-in and server screen's notes and its Cloudflare previews (kept minutes only).
	$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s", $wpdb->esc_like( '_transient_drxh_guard_msg_' ) . '%', $wpdb->esc_like( '_transient_timeout_drxh_guard_msg_' ) . '%', $wpdb->esc_like( '_transient_drxh_cf_' ) . '%', $wpdb->esc_like( '_transient_timeout_drxh_cf_' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	// Short-lived notes under the names of earlier versions (before 0.6.7).
	foreach ( array( 'drx_h_2fa_', 'drx_h_guard_msg_', 'drx_h_cf_', 'drx_hardening_', 'drx_activity_' ) as $doctorx_hardening_old ) {
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s", $wpdb->esc_like( '_transient_' . $doctorx_hardening_old ) . '%', $wpdb->esc_like( '_transient_timeout_' . $doctorx_hardening_old ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}
	// 0.5.0: the forwarding backlogs' marks and events dated in the past waiting apart, and the alert rules' hourly counts.
	// 0.7.1: sign-ins waiting for a code (rows drxh_hold_ and their list drxh_hold_index).
	// 0.7.1 review 1: on a network, the notes kept on accounts carry the site's number (see DoctorX_Hardening_Hold::meta_key()).
	if ( is_multisite() ) {
		foreach ( array( 'show', 'reset', 'cf', 'cf_office', 'cf_stale', 'guard_msg', 'sectest', 'said', 'imported', 'backfilled', 'stopped', 'ch', 'places_msg', 'front_msg', 'signin_msg', 'scan_msg', 'fw_msg' ) as $doctorx_hardening_name ) {
			delete_metadata( 'user', 0, '_drxh_hold_' . get_current_blog_id() . '_' . $doctorx_hardening_name, '', true );
		}
	}
	$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s", $wpdb->esc_like( 'doctorx_hardening_activity_fwd_mark_' ) . '%', $wpdb->esc_like( 'doctorx_hardening_activity_fwd_late_' ) . '%', $wpdb->esc_like( 'doctorx_hardening_activity_alert_n_' ) . '%', $wpdb->esc_like( 'drxh_hold_' ) . '%', $wpdb->esc_like( 'doctorx_hardening_n4_' ) . '%', $wpdb->esc_like( '_transient_doctorx_hardening_n4_' ) . '%', $wpdb->esc_like( '_transient_timeout_doctorx_hardening_n4_' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
}

// First what accounts kept (the same on every site of a network): the sealed keys and the backup
// codes are what matters most, so they go before the walk through the sites, which can be long.
foreach ( array( 'drxh_notes_hidden', 'drxh_activity_seen_id', '_drxh_totp', '_drxh_totp_on', '_drxh_totp_last', '_drxh_totp_codes', '_drxh_totp_pending', '_drxh_totp_fails', '_drxh_totp_told', '_drxh_totp_told_lock', '_drxh_mail_code', '_drxh_hold_show', '_drxh_hold_reset', '_drxh_hold_cf', '_drxh_hold_cf_office', '_drxh_hold_cf_stale', '_drxh_hold_guard_msg', '_drxh_hold_sectest', '_drxh_hold_said', '_drxh_hold_imported', '_drxh_hold_backfilled', '_drxh_hold_stopped', '_drxh_hold_ch', '_drxh_hold_places_msg', '_drxh_hold_front_msg', '_drxh_hold_signin_msg', '_drxh_hold_scan_msg', '_drxh_hold_fw_msg', 'doctorx_hardening_scan_signed_in', '_drxh_app_must', '_drxh_devices', '_drxh_breached', '_drxh_seen', 'drx_activity_seen_id', '_drx_h_totp', '_drx_h_totp_on', '_drx_h_totp_last', '_drx_h_totp_codes', '_drx_h_totp_pending', '_drx_h_totp_fails', '_drx_h_totp_told', '_drx_h_totp_told_lock', '_drx_h_mail_code' ) as $doctorx_hardening_key ) {
	delete_metadata( 'user', 0, $doctorx_hardening_key, '', true );
}
// 0.13.0: the page shown while the database cannot answer, only when this plugin wrote it (its first line says so).
$doctorx_hardening_db_error = trailingslashit( WP_CONTENT_DIR ) . 'db-error.php';
if ( file_exists( $doctorx_hardening_db_error ) ) {
	if ( ! class_exists( 'WP_Filesystem_Direct', false ) ) {
		require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-base.php';
		require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';
	}
	$doctorx_hardening_fs = new WP_Filesystem_Direct( null );
	if ( 0 === strpos( (string) $doctorx_hardening_fs->get_contents( $doctorx_hardening_db_error ), '<?php // DoctorX Hardening down page: written by the plugin' ) ) {
		wp_delete_file( $doctorx_hardening_db_error );
	}
}
/** 0.15.2: the down page's note to an admin, kept 5 minutes for the whole network (or the one site). */
function doctorx_hardening_uninstall_notes() {
	global $wpdb;
	$a = $wpdb->esc_like( '_site_transient_doctorx_hardening_' ) . '%';
	$b = $wpdb->esc_like( '_site_transient_timeout_doctorx_hardening_' ) . '%';
	if ( is_multisite() ) {
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->sitemeta} WHERE site_id = %d AND ( meta_key LIKE %s OR meta_key LIKE %s )", get_current_network_id(), $a, $b ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	} else {
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s", $a, $b ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}
}
doctorx_hardening_uninstall_notes();
// 0.20.0: the firewall (one for a whole network): its settings, blocks, state and rules, its data folder with the log,
// and its must-use loader. Lines it added to .user.ini or .htaccess are taken out (copies of the file as it was stay in
// its folder); its early file stays, doing nothing but run an earlier one, while a PHP setting may still name it.
DoctorX_Hardening_Firewall::remove_all();
if ( is_multisite() ) {
	delete_site_option( 'doctorx_hardening_seen_030' ); // The mark of a network-wide activation.
	delete_site_option( 'doctorx_hardening_down_network' ); // 0.13.0: the network's down page wording.
	foreach ( get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) as $doctorx_hardening_site ) {
		switch_to_blog( (int) $doctorx_hardening_site );
		doctorx_hardening_uninstall_site();
		restore_current_blog();
	}
	doctorx_hardening_gone_uninstall(); // Sites deleted while the plugin was not running there (includes/site-gone.php).
} else {
	doctorx_hardening_uninstall_site();
}
