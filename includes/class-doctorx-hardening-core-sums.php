<?php
/**
 * WordPress's own files compared with the checksums WordPress.org publishes for this version (get_core_checksums(),
 * the same call WordPress itself and "wp core verify-checksums" make). One copy of this work, used by two callers:
 * the activity record's daily check (DoctorX_Hardening_Activity_Core_Files) and the scan
 * (DoctorX_Hardening_Scan_Checks), which runs it in small steps.
 *
 * Files under wp-content are not compared: they change with every theme and plugin update.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Core_Sums {

	/** A file's hash is taken over at most this many bytes (see file_hash()). */
	const HASH_CAP = 268435456;

	/**
	 * A file's hash, read in parts and never past HASH_CAP bytes: a link to a file that never ends (in /proc, as a
	 * rule, where the size the disk gives is 0) cannot hold the scan. A file longer than that gets the hash of its
	 * first part with ":more" after it, which no published hash matches.
	 *
	 * @param string $path The file.
	 * @param string $algo md5 or sha256.
	 * @return string|false The hash, or false when the file cannot be read.
	 */
	public static function file_hash( $path, $algo = 'md5' ) {
		try {
			$file = new SplFileObject( $path, 'rb' );
			$ctx  = hash_init( $algo );
			$n    = 0;
			while ( ! $file->eof() ) {
				if ( $n >= self::HASH_CAP ) {
					return hash_final( $ctx ) . ':more';
				}
				$part = $file->fread( 1048576 );
				if ( false === $part ) {
					return false;
				}
				if ( '' === $part ) {
					break;
				}
				hash_update( $ctx, $part );
				$n += strlen( $part );
			}
			return hash_final( $ctx );
		} catch ( \Throwable $e ) {
			return false;
		}
	}

	/** @return string The folder WordPress lives in (a test may point it elsewhere). */
	public static function root() {
		/**
		 * The folder whose files are compared with WordPress's checksums.
		 *
		 * @param string $root ABSPATH.
		 */
		return trailingslashit( (string) apply_filters( 'doctorx_hardening_activity_core_root', ABSPATH ) );
	}

	/** @return string[] The languages to try: the site's package, the site's language, then English. */
	public static function locales() {
		global $wp_local_package;
		return array_values( array_unique( array_filter( array( is_string( $wp_local_package ) && '' !== $wp_local_package ? $wp_local_package : 'en_US', get_locale(), 'en_US' ) ) ) );
	}

	/** @return string This WordPress version. */
	public static function version() {
		global $wp_version;
		return (string) $wp_version;
	}

	/**
	 * The published checksums of this version in one language (asked of WordPress.org each time).
	 *
	 * @param string $locale Such as en_US.
	 * @return array file => md5, or an empty array.
	 */
	public static function get( $locale ) {
		if ( ! function_exists( 'get_core_checksums' ) ) {
			require_once ABSPATH . 'wp-admin/includes/update.php';
		}
		$sums = get_core_checksums( self::version(), $locale );
		return is_array( $sums ) ? $sums : array();
	}

	/**
	 * What is said when the checksums could not be had.
	 *
	 * @param string $locale The language asked for.
	 * @return WP_Error
	 */
	public static function failed( $locale ) {
		/* translators: 1: WordPress version, 2: language */
		return new WP_Error( 'core_files_check_failed', sprintf( __( 'Could not get the checksums of WordPress %1$s (%2$s) from WordPress.org.', 'doctorx-hardening' ), self::version(), $locale ) );
	}

	/**
	 * Compare core files with the published checksums. A file that matches another language's official copy is
	 * right (a site may use either).
	 *
	 * @param int   $from  Start at this file of the published list (0: the first). The scan passes where it stopped.
	 * @param float $until Stop by this moment (microtime( true )); 0: no limit.
	 * @return array|WP_Error { files: array file => { file, issue, expected_hash, actual_hash }, checked: int,
	 *                        locales: string[], next: int (where to go on from, or -1 when every file was compared) }
	 */
	public static function compare( $from = 0, $until = 0.0 ) {
		$locales = self::locales();
		$primary = array_shift( $locales );
		$sums    = self::get( $primary );
		if ( ! $sums ) {
			return self::failed( $primary );
		}
		$root    = self::root();
		$others  = null;
		$found   = array();
		$checked = 0;
		$used    = array( $primary );
		$i       = -1;
		$next    = -1;
		foreach ( $sums as $file => $expected ) {
			++$i;
			if ( $i < (int) $from ) {
				continue;
			}
			if ( $until > 0 && microtime( true ) > $until ) {
				$next = $i;
				break;
			}
			if ( 0 === strpos( (string) $file, 'wp-content' ) ) {
				continue;
			}
			++$checked;
			$path = $root . $file;
			if ( ! file_exists( $path ) ) {
				$found[ $file ] = array( 'file' => $file, 'issue' => 'missing', 'expected_hash' => $expected, 'actual_hash' => null );
				continue;
			}
			$actual = self::file_hash( $path );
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
					$o = self::get( $loc );
					if ( $o ) {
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
		return array( 'files' => $found, 'checked' => $checked, 'locales' => $used, 'next' => $next );
	}

	/**
	 * Every file name WordPress.org lists for this version, in any of the site's languages (to tell which files in
	 * the core folders are not WordPress's own).
	 *
	 * @return array|WP_Error file => true.
	 */
	public static function known() {
		$locales = self::locales();
		$primary = array_shift( $locales );
		$sums    = self::get( $primary );
		if ( ! $sums ) {
			return self::failed( $primary );
		}
		$known = array_fill_keys( array_keys( $sums ), true );
		foreach ( $locales as $loc ) {
			$known += array_fill_keys( array_keys( self::get( $loc ) ), true );
		}
		return $known;
	}
}
