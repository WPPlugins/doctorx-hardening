<?php
/**
 * Removing DoctorX Hardening deletes its settings (with the sign-in guard's, the paused and banned addresses and
 * the sealed Cloudflare token), the date kept for security.txt, its daily
 * job, its activity record (table and settings; Simple History's own tables are never touched), and everything kept for two-step sign-in on every account (the encrypted keys and the
 * backup codes). Signing in then takes only the password again. On a multisite network this
 * is done for every site of it.
 *
 * @package DoctorX_Hardening
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

/** One site's own settings, jobs and short-lived notes. */
function doctorx_hardening_uninstall_site() {
	global $wpdb;
	foreach ( array( 'doctorx_hardening', 'doctorx_hardening_security_txt', 'doctorx_hardening_two_step_key', 'doctorx_hardening_two_step_telling', 'doctorx_hardening_seen_030', 'doctorx_hardening_guard', 'doctorx_hardening_locks', 'doctorx_hardening_bans', 'doctorx_hardening_probe_hits', 'doctorx_hardening_cf', 'doctorx_hardening_cf_seen', 'doctorx_hardening_names', 'doctorx_hardening_self_check', 'doctorx_hardening_self_check_lock' ) as $option ) {
		delete_option( $option );
	}
	wp_clear_scheduled_hook( 'doctorx_hardening_daily' );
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
	$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $wpdb->prefix . 'drxh_activity' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.DirectDatabaseQuery.SchemaChange
	$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $wpdb->prefix . 'drx_activity' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.DirectDatabaseQuery.SchemaChange -- the table's name before 0.6.7, when the plugin is removed before it was renamed.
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
		foreach ( array( 'show', 'reset', 'cf', 'guard_msg', 'sectest', 'said', 'imported', 'backfilled', 'stopped', 'ch' ) as $doctorx_hardening_name ) {
			delete_metadata( 'user', 0, '_drxh_hold_' . get_current_blog_id() . '_' . $doctorx_hardening_name, '', true );
		}
	}
	$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s", $wpdb->esc_like( 'doctorx_hardening_activity_fwd_mark_' ) . '%', $wpdb->esc_like( 'doctorx_hardening_activity_fwd_late_' ) . '%', $wpdb->esc_like( 'doctorx_hardening_activity_alert_n_' ) . '%', $wpdb->esc_like( 'drxh_hold_' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
}

// First what accounts kept (the same on every site of a network): the sealed keys and the backup
// codes are what matters most, so they go before the walk through the sites, which can be long.
foreach ( array( 'drxh_notes_hidden', 'drxh_activity_seen_id', '_drxh_totp', '_drxh_totp_on', '_drxh_totp_last', '_drxh_totp_codes', '_drxh_totp_pending', '_drxh_totp_fails', '_drxh_totp_told', '_drxh_totp_told_lock', '_drxh_mail_code', '_drxh_hold_show', '_drxh_hold_reset', '_drxh_hold_cf', '_drxh_hold_guard_msg', '_drxh_hold_sectest', '_drxh_hold_said', '_drxh_hold_imported', '_drxh_hold_backfilled', '_drxh_hold_stopped', '_drxh_hold_ch', 'drx_activity_seen_id', '_drx_h_totp', '_drx_h_totp_on', '_drx_h_totp_last', '_drx_h_totp_codes', '_drx_h_totp_pending', '_drx_h_totp_fails', '_drx_h_totp_told', '_drx_h_totp_told_lock', '_drx_h_mail_code' ) as $doctorx_hardening_key ) {
	delete_metadata( 'user', 0, $doctorx_hardening_key, '', true );
}
if ( is_multisite() ) {
	delete_site_option( 'doctorx_hardening_seen_030' ); // The mark of a network-wide activation.
	foreach ( get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) as $doctorx_hardening_site ) {
		switch_to_blog( (int) $doctorx_hardening_site );
		doctorx_hardening_uninstall_site();
		restore_current_blog();
	}
} else {
	doctorx_hardening_uninstall_site();
}
