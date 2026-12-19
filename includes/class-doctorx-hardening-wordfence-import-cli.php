<?php
/**
 * WP-CLI: bring over Wordfence's settings.
 *
 *   wp doctorx-hardening wordfence-import --dry-run            say what would be brought over, change nothing
 *   wp doctorx-hardening wordfence-import                      bring over every part in this build
 *   wp doctorx-hardening wordfence-import --part=login         only one part: login, firewall or scan
 *
 * No secret is ever printed: the lines name what is carried over, not its value.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

if ( defined( 'WP_CLI' ) && WP_CLI && class_exists( 'WP_CLI_Command' ) ) {

	/**
	 * Bring over Wordfence's settings.
	 */
	class DoctorX_Hardening_Wordfence_Import_CLI extends WP_CLI_Command {

		/**
		 * Bring over Wordfence's settings to DoctorX Hardening.
		 *
		 * Only adds and switches on: nothing set here is switched off, the trusted list only grows, and nobody who
		 * already uses two-step sign-in here has it replaced.
		 *
		 * ## OPTIONS
		 *
		 * [--dry-run]
		 * : Say what would be brought over and change nothing.
		 *
		 * [--part=<part>]
		 * : Only one part.
		 * ---
		 * default: all
		 * options:
		 *   - all
		 *   - login
		 *   - firewall
		 *   - scan
		 * ---
		 *
		 * ## EXAMPLES
		 *
		 *     wp doctorx-hardening wordfence-import --dry-run
		 *     wp doctorx-hardening wordfence-import --part=login
		 *
		 * @param array $args  Not used.
		 * @param array $assoc Options.
		 */
		public function __invoke( $args, $assoc ) {
			$dry  = ! empty( $assoc['dry-run'] );
			$part = isset( $assoc['part'] ) ? (string) $assoc['part'] : 'all';
			foreach ( DoctorX_Hardening_Wordfence_Import::run( $part, $dry ) as $line ) {
				WP_CLI::log( $line );
			}
			if ( $dry ) {
				WP_CLI::success( 'Preview only: nothing was changed. Run it again without --dry-run to bring the settings over.' );
			} else {
				WP_CLI::success( 'Done. Check Settings, Hardening, Sign-in extras and alerts.' );
			}
		}
	}

	WP_CLI::add_command( 'doctorx-hardening wordfence-import', 'DoctorX_Hardening_Wordfence_Import_CLI' );
}
