<?php
/**
 * The daily check of WordPress's own files (Simple History's "Core Files Logger"): each core file is compared with
 * the checksums WordPress.org publishes for this version (get_core_checksums(), the same call WordPress itself and
 * "wp core verify-checksums" make). A file that is changed or missing is recorded once, when it is first found
 * (core_files_modified); files that are right again are recorded too (core_files_restored); a check that cannot get
 * the checksums is recorded once until a check works again (core_files_check_failed).
 *
 * Off unless "Check WordPress's own files every day" is ticked (and the record is on). Files under wp-content are
 * not checked: they change with every theme and plugin update.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Activity_Core_Files {

	const STATE = 'doctorx_hardening_activity_core_files';

	/** @return string The folder WordPress lives in (a test may point it elsewhere). */
	private static function root() {
		/**
		 * The folder whose files are compared with WordPress's checksums.
		 *
		 * @param string $root ABSPATH.
		 */
		return trailingslashit( (string) apply_filters( 'doctorx_hardening_activity_core_root', ABSPATH ) );
	}

	/** @return string[] The languages to try: the site's package, the site's language, then English. */
	private static function locales() {
		global $wp_local_package;
		return array_values( array_unique( array_filter( array( is_string( $wp_local_package ) && '' !== $wp_local_package ? $wp_local_package : 'en_US', get_locale(), 'en_US' ) ) ) );
	}

	/**
	 * Compare every core file with the published checksums.
	 *
	 * @return array|WP_Error { files: array file => { file, issue, expected_hash, actual_hash }, checked: int, locales: string[] }
	 */
	public static function scan() {
		global $wp_version;
		if ( ! function_exists( 'get_core_checksums' ) ) {
			require_once ABSPATH . 'wp-admin/includes/update.php';
		}
		$locales = self::locales();
		$primary = array_shift( $locales );
		$sums    = get_core_checksums( $wp_version, $primary );
		if ( ! is_array( $sums ) || ! $sums ) {
			/* translators: 1: WordPress version, 2: language */
			return new WP_Error( 'core_files_check_failed', sprintf( __( 'Could not get the checksums of WordPress %1$s (%2$s) from WordPress.org.', 'doctorx-hardening' ), $wp_version, $primary ) );
		}
		$root    = self::root();
		$others  = null;
		$found   = array();
		$checked = 0;
		$used    = array( $primary );
		foreach ( $sums as $file => $expected ) {
			if ( 0 === strpos( (string) $file, 'wp-content' ) ) {
				continue;
			}
			++$checked;
			$path = $root . $file;
			if ( ! file_exists( $path ) ) {
				$found[ $file ] = array( 'file' => $file, 'issue' => 'missing', 'expected_hash' => $expected, 'actual_hash' => null );
				continue;
			}
			$actual = md5_file( $path );
			if ( false === $actual ) {
				$found[ $file ] = array( 'file' => $file, 'issue' => 'unreadable', 'expected_hash' => $expected, 'actual_hash' => null );
				continue;
			}
			if ( $actual === $expected ) {
				continue;
			}
			if ( null === $others ) {
				$others = array();
				foreach ( $locales as $loc ) {
					$o = get_core_checksums( $wp_version, $loc );
					if ( is_array( $o ) && $o ) {
						$others[ $loc ] = $o;
						$used[]         = $loc;
					}
				}
			}
			foreach ( $others as $o ) {
				if ( isset( $o[ $file ] ) && $o[ $file ] === $actual ) {
					continue 2; // The official file of another language the site may use.
				}
			}
			$found[ $file ] = array( 'file' => $file, 'issue' => 'modified', 'expected_hash' => $expected, 'actual_hash' => $actual );
		}
		return array( 'files' => $found, 'checked' => $checked, 'locales' => $used );
	}

	/**
	 * The daily job: scan, then record what changed since the last scan.
	 *
	 * @return string 'modified', 'restored', 'both', 'failed', 'same'.
	 */
	public static function run() {
		$was    = get_option( self::STATE, array() );
		$was    = is_array( $was ) ? $was : array();
		$before = isset( $was['files'] ) && is_array( $was['files'] ) ? $was['files'] : array();
		$res    = self::scan();
		if ( is_wp_error( $res ) ) {
			if ( empty( $was['failed'] ) ) {
				DoctorX_Hardening_Activity::log( 'CoreFilesLogger', 'core_files_check_failed', 'warning', array( '_initiator' => 'wp', 'error_message' => $res->get_error_message() ) );
			}
			$was['failed'] = 1;
			update_option( self::STATE, $was, false );
			return 'failed';
		}
		$now      = $res['files'];
		$new      = array_diff_key( $now, $before );
		$restored = array_diff_key( $before, $now );
		$said     = array();
		if ( $new ) {
			DoctorX_Hardening_Activity::log(
				'CoreFilesLogger',
				'core_files_modified',
				'warning',
				array(
					'_initiator'       => 'wp',
					'file_count'       => count( $new ),
					'modified_files'   => array_keys( $new ),
					'file_details'     => array_values( $new ),
					'files_checked'    => $res['checked'],
					'checksum_locales' => implode( ', ', $res['locales'] ),
				)
			);
			$said[] = 'modified';
		}
		if ( $restored && $before ) {
			DoctorX_Hardening_Activity::log(
				'CoreFilesLogger',
				'core_files_restored',
				'info',
				array(
					'_initiator'           => 'wp',
					'file_count'           => count( $restored ),
					'restored_files'       => array_keys( $restored ),
					'file_details'         => array_values( $restored ),
					'still_modified_count' => count( $now ),
					'checksum_locales'     => implode( ', ', $res['locales'] ),
				)
			);
			$said[] = 'restored';
		}
		update_option( self::STATE, array( 'files' => $now, 'failed' => 0, 'at' => time(), 'checked' => $res['checked'] ), false );
		return $said ? implode( '+', $said ) : 'same';
	}
}
