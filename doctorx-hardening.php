<?php
/**
 * Plugin Name: DoctorX Hardening
 * Plugin URI: https://www.doctorx.ca/store/doctorx-hardening/
 * Description: Small, plain protections for a public WordPress site: visitors can no longer list your user accounts or everything your plugins can do, each person can add a code from their phone to their sign-in, a security.txt file tells researchers whom to contact, and an activity record (off until you switch it on) keeps who did what on the site. Each one is on Settings → Hardening.
 * Version: 0.19.2
 * Requires at least: 6.2
 * Requires PHP: 7.4
 * Author: DoctorX.ca
 * Author URI: https://www.doctorx.ca/
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/old-licenses/gpl-2.0.html
 * Text Domain: doctorx-hardening
 * Domain Path: /languages
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

define( 'DOCTORX_HARDENING_VERSION', '0.19.2' );
define( 'DOCTORX_HARDENING_DIR', plugin_dir_path( __FILE__ ) );

require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-hold.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-totp.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-two-step.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-front-app.php'; // Two-step sign-in on the website itself (off until switched on).
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-security-txt.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-admin.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-activity.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-activity-loggers.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-activity-admin.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-activity-extras.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-activity-import.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-activity-origin.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-activity-corefiles.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-activity-insights.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-activity-vault.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-activity-forward.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-activity-alerts.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-activity-geo.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-activity-plugins.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-activity-tools.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-activity-more.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-guard.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-trusted-names.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-door.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-probe-ban.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-wave.php'; // 0.16.0: many addresses at once (off until switched on).
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-mail-code.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-cloudflare.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-server-rules.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-self-check.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-media-trees.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-same-site.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-csp.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-csp-admin.php'; // Its hooks start on dashboard screens only. Settings → Hardening links to its tab.
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-cli.php';
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-down-page.php'; // 0.13.0: down pages kept in step on a network (off until switched on).
require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-places.php'; // 0.15.0: where visitors come from (off until switched on).
require_once __DIR__ . '/includes/site-deleted.php'; // sdel1: a deleted site of a network takes this plugin's data with it.

DoctorX_Hardening::rename_once(); // Names of earlier versions moved to this plugin's prefix, once, before anything reads them.
DoctorX_Hardening::init();
DoctorX_Hardening_Hold::init(); // What a person is in the middle of, kept in the database: rows past their time go daily.
DoctorX_Hardening_Activity::init(); // Off by default: then it adds nothing at all.
DoctorX_Hardening_Guard::init(); // Sign-in guard, hidden door, probe ban, Cloudflare: each off until switched on.
DoctorX_Hardening_Front_App::init(); // The two-step panel and wall on the website: each off until switched on.
DoctorX_Hardening_Trusted_Names::init(); // Host names on the trusted list, looked up every 15 minutes: nothing until a name is written there.
DoctorX_Hardening_Self_Check::init(); // Daily read-only check of private folders and shared caching.
DoctorX_Hardening_Media_Trees::init(); // Very large folders of pictures and Wordfence's scan: only with Wordfence, nothing changed without the button.
DoctorX_Hardening_Same_Site::init(); // A signed-in person's background requests from another website are refused.
DoctorX_Hardening_Csp::init(); // Content policy reports: off until switched on, and then report-only (nothing blocked).
DoctorX_Hardening_Down_Page::init(); // Down page files: nothing is written until it is switched on.
DoctorX_Hardening_Places::init(); // Where visitors come from: nothing until switched on and a city file is downloaded.
if ( is_admin() ) {
	require_once DOCTORX_HARDENING_DIR . 'includes/class-doctorx-hardening-guard-admin.php';
	DoctorX_Hardening_Admin::init();
	DoctorX_Hardening_Guard_Admin::init();
	DoctorX_Hardening_Csp_Admin::init();
	DoctorX_Hardening_Places::admin_init();
}

// Translations: WordPress loads them from translate.wordpress.org by itself (WordPress.org edition).

add_filter(
	'plugin_action_links_' . plugin_basename( __FILE__ ),
	static function ( $links ) {
		array_unshift( $links, '<a href="' . esc_url( DoctorX_Hardening_Admin::url() ) . '">' . esc_html__( 'Settings', 'doctorx-hardening' ) . '</a>' );
		return $links;
	}
);

register_activation_hook( __FILE__, array( 'DoctorX_Hardening_Admin', 'activated' ) );

register_deactivation_hook(
	__FILE__,
	static function ( $network_wide = false ) {
		// Nothing is deleted: what each person set up for two-step sign-in is kept for when the plugin is switched back on.
		wp_clear_scheduled_hook( 'doctorx_hardening_daily' );
		wp_clear_scheduled_hook( 'doctorx_hardening_activity_daily' );
		wp_clear_scheduled_hook( 'doctorx_hardening_activity_purge_more' );
		wp_clear_scheduled_hook( DoctorX_Hardening_Trusted_Names::HOOK );
		DoctorX_Hardening_Csp::deactivated( $network_wide ); // Kept pages would go on sending the content policy report header.
		DoctorX_Hardening_Places::deactivated( $network_wide ); // Kept pages would go on asking to count visitors (0.15.0 review 1).
		// But while it is off nobody is asked for a code, and the people who relied on that are told, and by whom.
		if ( DoctorX_Hardening::is_on( 'two_step' ) ) {
			$who = wp_get_current_user();
			DoctorX_Hardening_Two_Step::tell_stopped(
				$who && $who->exists()
					/* translators: %s: name of the person who deactivated the plugin */
					? sprintf( __( 'The plugin that provides it (DoctorX Hardening) was deactivated by %s.', 'doctorx-hardening' ), $who->display_name )
					: __( 'The plugin that provides it (DoctorX Hardening) was deactivated.', 'doctorx-hardening' )
			);
		}
	}
);
