<?php
/**
 * A site of a network is deleted: this plugin's activity record of that site (its table) and the notes kept on accounts
 * for that site go with the site, as when the plugin is deleted (uninstall.php). WordPress itself removes the site's
 * settings, scheduled jobs and uploaded files (the activity log files among them). What accounts keep for every site of
 * the network (two-step sign-in) stays for the other sites. Nothing of another site or of the main site is touched.
 * Archiving a site, marking it as spam or switching the plugin off changes nothing.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

require_once __DIR__ . '/site-gone.php';

/**
 * The tables WordPress drops with a deleted site: this plugin's activity record of that site too.
 *
 * @param string[] $tables  The tables WordPress drops.
 * @param int      $site_id The site being deleted.
 * @return string[]
 */
function doctorx_hardening_site_drop_tables( $tables, $site_id = 0 ) {
	global $wpdb;
	$tables  = is_array( $tables ) ? $tables : array();
	$site_id = (int) $site_id;
	$prefix  = $wpdb->get_blog_prefix( $site_id );
	if ( $site_id <= 0 || is_main_site( $site_id ) || $prefix === $wpdb->base_prefix ) {
		return $tables;
	}
	$tables[] = $prefix . 'drxh_activity';
	$tables[] = $prefix . 'drx_activity'; // The table's name before 0.6.7.
	return array_values( array_unique( $tables ) );
}
add_filter( 'wpmu_drop_tables', 'doctorx_hardening_site_drop_tables', 10, 2 );

/**
 * The notes kept on accounts for the deleted site (their keys carry the site's number, DoctorX_Hardening_Hold::meta_key()).
 *
 * @param WP_Site $site The site being deleted.
 */
function doctorx_hardening_site_leaving( $site ) {
	global $wpdb;
	$site_id = is_object( $site ) && isset( $site->blog_id ) ? (int) $site->blog_id : 0;
	if ( $site_id <= 0 || is_main_site( $site_id ) || $wpdb->get_blog_prefix( $site_id ) === $wpdb->base_prefix ) {
		return;
	}
	doctorx_hardening_site_meta_clear( $site_id );
}
add_action( 'wp_uninitialize_site', 'doctorx_hardening_site_leaving', 5 );
