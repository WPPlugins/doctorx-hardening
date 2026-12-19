<?php
/**
 * Clean-up of old option and cron names. Nothing is downloaded.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

/**
 * Old option and cron names, taken away when found.
 */
final class DoctorX_Hardening_Firewall_Feed {

	/** An old option name (removed by the clean-up and the uninstall). */
	const OPTION = 'doctorx_hardening_firewall_feed';

	/** An old cron name (never scheduled here, cleared when found). */
	const HOOK = 'doctorx_hardening_firewall_feed';

	/**
	 * Never scheduled: an old cron entry is cleared.
	 *
	 * @param bool $on The firewall is on (not used).
	 */
	public static function ensure( $on ) {
		unset( $on );
		if ( wp_next_scheduled( self::HOOK ) ) {
			wp_clear_scheduled_hook( self::HOOK );
		}
	}
}
