<?php
/**
 * Very large folders of pictures under uploads, and Wordfence's scan (idea from BuyRealty, logic only).
 *
 * Wordfence's scan walks every folder under uploads and keeps the state of its walk in memory. A site that keeps a
 * very large tree of picture folders there (listing photos from a feed, say: hundreds of thousands of folders) can
 * have the scan run out of memory and stop without finishing, every time. Wordfence's own setting "Exclude files from
 * scan that match these wildcard patterns" (scan_exclude, one pattern per line) is asked about a folder before the
 * folder is listed: a folder named there is not walked at all.
 *
 * What this does:
 *   - Only while Wordfence is active (its class wfConfig is loaded). Without Wordfence nothing here runs.
 *   - Looks, with a hard budget, at the top-level folders of uploads: a folder with 20,000 folders or more below it is
 *     a very large tree. Counting stops at that number, and the whole look stops after about one second (what it did
 *     not reach is looked at first next time). It runs with the daily job and on this plugin's screens, at most once
 *     a day, and the answer is kept. Products can name their own picture folders with the filter
 *     doctorx_hardening_static_media_folders. The media library's year folders are never offered.
 *   - Says so on this plugin's screens, with what skipping gives up (a stray .php file in those folders would not be
 *     flagged by the scan) and why that is safe only when PHP cannot run in uploads.
 *   - Offers the button "Skip these folders in Wordfence's scan" only when PHP is proven not to run there: a harmless
 *     test .php file put in each folder, fetched as a visitor, refused or not run, and deleted at once.
 *   - The button adds two lines per folder to Wordfence's list through Wordfence's own wfConfig::get() and set():
 *     wp-content/uploads/<folder> (the folder is not listed) and wp-content/uploads/<folder>/* (anything below it,
 *     however it is reached). The rest of the list stays byte for byte, and Undo puts the list back.
 *   - Nothing in Wordfence is changed without the button.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Media_Trees {

	/** The last look (not loaded on every page). */
	const OPTION = 'doctorx_hardening_media_trees';

	/** What the button changed in Wordfence, for Undo. */
	const UNDO = 'doctorx_hardening_media_trees_undo';

	/** Folders below a top-level folder of uploads that make it a very large tree (counting stops here). */
	const SIZE = 20000;

	/** The whole look stops after this many seconds. */
	const SECONDS = 1.0;

	/** At most this many top-level folders of uploads are looked at. */
	const MAX_TOP = 300;

	/** At most this many folders get the test .php file in one run. */
	const MAX_PROBE = 5;

	/** A look older than this is made again (on the screen or by the daily job). */
	const AGE = DAY_IN_SECONDS;

	/** The answer of the test .php file is good this long. */
	const PHP_AGE = 7 * DAY_IN_SECONDS;

	/** A test file older than this (seconds) was left by a run that was killed: the next run removes it. */
	const STALE = 600;

	/** The test files written and not yet known to be gone (full paths and when): only these are ever removed later. */
	const FILES = 'doctorx_hardening_media_trees_files';

	/** One fetch of the test waits at most this many seconds. */
	const FETCH_WAIT = 5;

	/** One press of "Check again" tests folders for at most this many seconds; the rest wait for the next press. */
	const PRESS_BUDGET = 25;

	/** Wordfence's setting. */
	const WF_KEY = 'scan_exclude';

	/** @var string[] Test files on disk right now: removed at shutdown too, when PHP dies in the middle of a fetch. */
	private static $pending = array();

	/** @var array What the last look counted (for the checks): folder => folders counted, seconds, cut short. */
	private static $stats = array();

	public static function init() {
		add_action( 'doctorx_hardening_daily', array( __CLASS__, 'daily' ) );
		if ( is_admin() ) {
			foreach ( array( 'skip', 'undo', 'php' ) as $do ) {
				add_action( 'admin_post_drxh_wf_' . $do, array( __CLASS__, 'do_' . $do ) );
			}
			add_action( 'admin_notices', array( __CLASS__, 'notice' ) );
		}
	}

	/** @return bool Wordfence is loaded (its own settings class, with get and set). */
	public static function wordfence() {
		return class_exists( 'wfConfig', false ) && is_callable( array( 'wfConfig', 'get' ) ) && is_callable( array( 'wfConfig', 'set' ) );
	}

	/**
	 * The daily job: look again, and remove test files a killed run left behind. Nothing without Wordfence. It never
	 * writes a test file itself: that happens only when somebody presses "Check again".
	 */
	public static function daily() {
		if ( ! self::wordfence() ) {
			return;
		}
		self::look( true );
		self::sweep();
	}

	/**
	 * May this person change Wordfence's list? Its setting holds for the whole network on a multisite network, so
	 * there only a network administrator may.
	 *
	 * @return bool
	 */
	public static function may() {
		return current_user_can( DoctorX_Hardening_Admin::CAP ) && ( ! is_multisite() || is_super_admin() );
	}

	/** @return string[] Folders the button added to Wordfence's list (still there for Undo). */
	public static function skipped() {
		$u = get_option( self::UNDO, array() );
		return is_array( $u ) && ! empty( $u['folders'] ) ? array_values( array_map( 'strval', (array) $u['folders'] ) ) : array();
	}

	/* ------------------------------------------------------------------ the look */

	/** @return string Uploads, normalized, without a trailing slash ('' when there is none). */
	private static function base() {
		$up   = wp_upload_dir( null, false );
		$base = untrailingslashit( wp_normalize_path( (string) $up['basedir'] ) );
		return '' !== $base && is_dir( $base ) ? $base : '';
	}

	/**
	 * The kept look, made again when it is older than a day (or when asked).
	 *
	 * @param bool $fresh Look again now.
	 * @return array time, large (name => folders counted), named (names), pending (names not reached), php.
	 */
	public static function look( $fresh = false ) {
		$was = self::last();
		if ( ! $fresh && ! empty( $was['time'] ) && (int) $was['time'] > time() - self::AGE ) {
			return $was;
		}
		$now = self::measure( $was );
		if ( isset( $was['php'] ) ) {
			$now['php'] = $was['php'];
		}
		update_option( self::OPTION, $now, false );
		return $now;
	}

	/** @return array The last look, as kept. */
	public static function last() {
		$r = get_option( self::OPTION, array() );
		return is_array( $r ) ? $r : array();
	}

	/** @return array What the last measure() counted: folder => n, seconds, cut. */
	public static function stats() {
		return self::$stats;
	}

	/**
	 * Folders that products name as their own picture folders, as names of top-level folders of uploads.
	 *
	 * @param string $base Uploads.
	 * @return string[]
	 */
	private static function named( $base ) {
		/**
		 * Folders of uploads that only hold pictures or other static files your products keep (a feed's listing
		 * photos, say), to be offered for skipping in Wordfence's scan. A name of a top-level folder of uploads, or a
		 * path inside uploads (its top-level folder is taken).
		 *
		 * @param string[] $folders Such as 'listing-photos'.
		 */
		$list = (array) apply_filters( 'doctorx_hardening_static_media_folders', array() );
		$out  = array();
		foreach ( $list as $one ) {
			if ( ! is_string( $one ) || '' === trim( $one ) ) {
				continue;
			}
			$one = wp_normalize_path( trim( $one ) );
			if ( 0 === strpos( $one, $base . '/' ) ) {
				$one = substr( $one, strlen( $base ) + 1 );
			}
			$top = (string) strtok( ltrim( $one, '/' ), '/' );
			if ( self::fit( $base, $top ) ) {
				$out[ $top ] = $top;
			}
		}
		return array_values( $out );
	}

	/**
	 * Can this top-level folder be offered? A real folder (not a link), not hidden, not a year folder of the media
	 * library, not the folders of a network's other sites (sites, blogs.dir), a plain name.
	 *
	 * @param string $base Uploads.
	 * @param string $name Its name.
	 * @return bool
	 */
	private static function fit( $base, $name ) {
		if ( is_multisite() && in_array( $name, array( 'sites', 'blogs.dir' ), true ) ) {
			return false;
		}
		return '' !== $name && '.' !== $name[0] && ! preg_match( '/^\d{4}$/', $name ) && preg_match( '/^[A-Za-z0-9._ -]+$/', $name ) && is_dir( $base . '/' . $name ) && ! is_link( $base . '/' . $name );
	}

	/**
	 * Look at the top-level folders of uploads, with the budget. Folders the last look did not reach go first; a folder
	 * the last look had to cut short goes last (so one folder too costly for a look never keeps the others from being
	 * looked at). It starts counting again from zero each time; a folder cut short twice in a row with a quarter of
	 * the size already counted in folders is taken as a very large tree. Folders not reached keep what the last look
	 * found.
	 *
	 * @param array $was The last look.
	 * @return array time, large, named, pending, cut.
	 */
	private static function measure( array $was = array() ) {
		$start       = microtime( true );
		$seconds     = self::seconds();
		$until       = $start + $seconds;
		$size        = self::size();
		self::$stats = array(
			'folders' => array(),
			'seconds' => 0.0,
			'cut'     => false,
		);
		$out         = array(
			'time'    => time(),
			'large'   => array(),
			'named'   => array(),
			'pending' => array(),
			'cut'     => array(),
		);
		$base        = self::base();
		if ( '' === $base ) {
			return $out;
		}
		$out['named'] = self::named( $base );
		$names        = array();
		$dh           = is_readable( $base ) ? opendir( $base ) : false;
		if ( false !== $dh ) {
			$read = 0;
			while ( true ) {
				$name = readdir( $dh );
				if ( false === $name ) {
					break;
				}
				if ( 0 === ( ++$read % 256 ) && microtime( true ) >= $until ) {
					self::$stats['cut'] = true;
					break; // Uploads itself holds very many files: the folders seen so far are enough for this look.
				}
				if ( self::fit( $base, (string) $name ) && ! in_array( $name, $out['named'], true ) ) {
					$names[] = (string) $name;
					if ( count( $names ) >= self::MAX_TOP ) {
						break; // Only folders count toward the limit.
					}
				}
			}
			closedir( $dh );
		}
		sort( $names, SORT_STRING );
		$prev_large = (array) ( $was['large'] ?? array() );
		$prev_cut   = (array) ( $was['cut'] ?? array() );
		$first      = array_values( array_diff( array_intersect( array_map( 'strval', (array) ( $was['pending'] ?? array() ) ), $names ), array_keys( $prev_cut ) ) );
		$last       = array_values( array_intersect( array_map( 'strval', array_keys( $prev_cut ) ), $names ) );
		$order      = array_values( array_unique( array_merge( $first, array_diff( $names, $first, $last ), $last ) ) );
		$reached    = array();
		foreach ( $order as $i => $name ) {
			if ( microtime( true ) >= $until ) {
				$out['pending']     = array_slice( $order, $i );
				self::$stats['cut'] = true;
				break;
			}
			$reached[ $name ]                = true;
			$c                               = self::count_folders( $base . '/' . $name, $size, $until );
			self::$stats['folders'][ $name ] = $c['n'];
			if ( $c['n'] >= $size ) {
				$out['large'][ $name ] = $c['n'];
			} elseif ( ! $c['done'] ) {
				// Cut short in this folder: it goes last next time. Cut short twice in a row with many folders: large.
				$out['cut'][ $name ] = $c['n'];
				if ( isset( $prev_cut[ $name ] ) && min( (int) $prev_cut[ $name ], $c['n'] ) >= (int) ceil( $size / 4 ) ) {
					$out['large'][ $name ] = max( (int) $prev_cut[ $name ], $c['n'] );
				}
				$out['pending']     = array_slice( $order, $i + 1 );
				self::$stats['cut'] = true;
				break;
			}
		}
		foreach ( $prev_large as $name => $n ) {
			if ( ! isset( $reached[ $name ] ) && in_array( $name, $names, true ) ) {
				$out['large'][ $name ] = $n; // Not reached this time: what the last look found stands.
			}
		}
		self::$stats['seconds'] = microtime( true ) - $start;
		return $out;
	}

	/**
	 * Count the folders below a folder, one name at a time, stopping at $limit or at $until.
	 *
	 * @param string $dir   Folder.
	 * @param int    $limit Stop counting here.
	 * @param float  $until Stop at this moment.
	 * @return array n (folders counted), done (true when the count is final: all counted, or $limit reached).
	 */
	private static function count_folders( $dir, $limit, $until ) {
		$n     = 0;
		$queue = array( $dir );
		$i     = 0;
		while ( isset( $queue[ $i ] ) ) {
			$here = $queue[ $i ];
			unset( $queue[ $i ] );
			++$i;
			$dh = is_dir( $here ) && is_readable( $here ) ? opendir( $here ) : false;
			if ( false === $dh ) {
				continue; // An unreadable folder is skipped.
			}
			$seen = 0;
			while ( true ) { // One name at a time: a folder is never read whole into memory.
				$name = readdir( $dh );
				if ( false === $name ) {
					break;
				}
				if ( 0 === ( ++$seen % 256 ) && microtime( true ) >= $until ) {
					closedir( $dh );
					return array(
						'n'    => $n,
						'done' => false,
					);
				}
				if ( '.' === $name || '..' === $name ) {
					continue;
				}
				$path = $here . '/' . $name;
				if ( is_dir( $path ) && ! is_link( $path ) ) {
					++$n;
					if ( $n >= $limit ) {
						closedir( $dh );
						return array(
							'n'    => $n,
							'done' => true,
						);
					}
					$queue[] = $path;
				}
			}
			closedir( $dh );
			if ( microtime( true ) >= $until && isset( $queue[ $i ] ) ) {
				return array(
					'n'    => $n,
					'done' => false,
				);
			}
		}
		return array(
			'n'    => $n,
			'done' => true,
		);
	}

	/** @return int Folders that make a very large tree. */
	private static function size() {
		/**
		 * How many folders below a top-level folder of uploads make it a very large tree (counting stops there).
		 *
		 * @param int $size 20000.
		 */
		return max( 10, (int) apply_filters( 'doctorx_hardening_media_tree_size', self::SIZE ) );
	}

	/** @return float The budget of one look, in seconds. */
	private static function seconds() {
		/**
		 * How long one look at the folders of uploads may take, in seconds (at most 5).
		 *
		 * @param float $seconds 1.0.
		 */
		return min( 5.0, max( 0.0, (float) apply_filters( 'doctorx_hardening_media_tree_seconds', self::SECONDS ) ) );
	}

	/**
	 * Folders the scan of this plugin's own self-check leaves alone without listing them: the very large trees of the
	 * kept look and the folders products name. Only names already known: nothing is counted here.
	 *
	 * @return string[] Names of top-level folders of uploads.
	 */
	public static function known_large() {
		$base = self::base();
		if ( '' === $base ) {
			return array();
		}
		$last = self::last();
		return array_values( array_unique( array_merge( self::named( $base ), array_map( 'strval', array_keys( (array) ( $last['large'] ?? array() ) ) ) ) ) );
	}

	/* ------------------------------------------------------------------ Wordfence's list */

	/**
	 * Uploads as Wordfence's scan names it: relative to the WordPress folder, without a leading slash. Wordfence
	 * names the content folder wp-content wherever it really is, and a folder set by the UPLOADS constant
	 * wp-content/uploads. Usually one name; two when uploads is reached both ways.
	 *
	 * @return string[] Such as array( 'wp-content/uploads' ).
	 */
	public static function wf_uploads() {
		$up    = wp_upload_dir( null, false );
		$base  = untrailingslashit( wp_normalize_path( (string) $up['basedir'] ) );
		$root  = untrailingslashit( wp_normalize_path( ABSPATH ) );
		$cont  = untrailingslashit( wp_normalize_path( WP_CONTENT_DIR ) );
		$names = array();
		$set   = defined( 'UPLOADS' ) && UPLOADS ? untrailingslashit( wp_normalize_path( ABSPATH . UPLOADS ) ) : '';
		if ( '' !== $set && 0 === strpos( $base . '/', $set . '/' ) ) {
			$names[] = 'wp-content/uploads' . substr( $base, strlen( $set ) );
		}
		if ( 0 === strpos( $base . '/', $cont . '/' ) ) {
			$names[] = trim( 'wp-content' . substr( $base, strlen( $cont ) ), '/' );
		} elseif ( 0 === strpos( $base . '/', $root . '/' ) ) {
			$names[] = trim( substr( $base, strlen( $root ) ), '/' );
		}
		$names = array_values( array_unique( array_filter( array_map( 'trim', $names ) ) ) );
		return $names ? $names : array( 'wp-content/uploads' );
	}

	/**
	 * The lines for a folder: the folder (Wordfence then does not list it) and everything below it.
	 *
	 * @param string $name Top-level folder of uploads.
	 * @return string[]
	 */
	public static function lines_for( $name ) {
		$out = array();
		foreach ( self::wf_uploads() as $up ) {
			$out[] = $up . '/' . $name;
			$out[] = $up . '/' . $name . '/*';
		}
		return $out;
	}

	/** @return string Wordfence's list as it is now. */
	private static function wf_value() {
		$v = call_user_func( array( 'wfConfig', 'get' ), self::WF_KEY, '' );
		return is_string( $v ) ? $v : '';
	}

	/**
	 * Is the folder already left out by the list? Matched the way Wordfence matches (each line a wildcard pattern, *
	 * for anything, matched against the end of the path, case ignored), for the folder itself: the folder is then not
	 * listed.
	 *
	 * @param string $name  Top-level folder of uploads.
	 * @param string $value Wordfence's list.
	 * @return bool
	 */
	public static function excluded( $name, $value ) {
		$res = array();
		foreach ( explode( "\n", str_replace( array( "\r", ',' ), array( '', "\n" ), (string) $value ) ) as $line ) {
			$line = trim( $line );
			if ( '' !== $line && '*' !== $line ) {
				$res[] = '/(?:' . str_replace( '\*', '.*', preg_quote( $line, '/' ) ) . ')$/i';
			}
		}
		foreach ( self::wf_uploads() as $up ) {
			$hit = false;
			foreach ( $res as $re ) {
				// Wordfence names a path with or without a leading slash, depending on how it reached it: either form.
				if ( preg_match( $re, $up . '/' . $name ) || preg_match( $re, '/' . $up . '/' . $name ) ) {
					$hit = true;
					break;
				}
			}
			if ( ! $hit ) {
				return false; // Reached this way, the folder is still listed.
			}
		}
		return true;
	}

	/**
	 * The folders to offer: very large trees and named folders, not yet left out by Wordfence's list.
	 *
	 * @param array|null $look A look (the kept one when null).
	 * @return string[]
	 */
	public static function to_skip( $look = null ) {
		if ( ! self::wordfence() ) {
			return array();
		}
		$look  = is_array( $look ) ? $look : self::last();
		$value = self::wf_value();
		$out   = array();
		foreach ( array_merge( (array) ( $look['named'] ?? array() ), array_keys( (array) ( $look['large'] ?? array() ) ) ) as $name ) {
			$name = (string) $name;
			if ( '' !== $name && ! self::excluded( $name, $value ) ) {
				$out[ $name ] = $name;
			}
		}
		sort( $out );
		return array_values( $out );
	}

	/* ------------------------------------------------------------------ PHP in uploads */

	/**
	 * When each folder was last tested, and what the test said.
	 *
	 * @param array|null $look A look (the kept one when null).
	 * @return array name => array( state, at ).
	 */
	public static function php_results( $look = null ) {
		$look = is_array( $look ) ? $look : self::last();
		$php  = (array) ( $look['php'] ?? array() );
		$out  = array();
		foreach ( (array) ( $php['folders'] ?? array() ) as $name => $state ) {
			$out[ (string) $name ] = array(
				'state' => (string) $state,
				'at'    => (int) ( $php['at'][ $name ] ?? ( $php['time'] ?? 0 ) ),
			);
		}
		return $out;
	}

	/**
	 * Is it proven that PHP does not run in these folders? The last test of each, less than a week old, reached the
	 * folder on this server and was refused there.
	 *
	 * @param string[]   $folders Names.
	 * @param array|null $look    A look (the kept one when null).
	 * @return bool
	 */
	public static function php_safe( array $folders, $look = null ) {
		if ( ! $folders ) {
			return false;
		}
		$by = self::php_results( $look );
		foreach ( $folders as $f ) {
			if ( 'refused' !== ( $by[ $f ]['state'] ?? '' ) || $by[ $f ]['at'] < time() - self::PHP_AGE ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * The address of uploads on this site's own server, for the test. Uploads served from another host (Settings >
	 * Media "Full URL path to files", a pull CDN) would answer for that host, not for this server: then the address is
	 * made from the site's own address and uploads' place under the WordPress folder. Uploads outside the WordPress
	 * folder has no such address: '' (the test cannot tell).
	 *
	 * @return string Without a trailing slash.
	 */
	public static function test_url() {
		$up    = wp_upload_dir( null, false );
		$url   = untrailingslashit( (string) $up['baseurl'] );
		$host  = strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );
		$hosts = array( strtolower( (string) wp_parse_url( home_url( '/' ), PHP_URL_HOST ) ), strtolower( (string) wp_parse_url( site_url( '/' ), PHP_URL_HOST ) ) );
		if ( '' !== $host && in_array( $host, $hosts, true ) ) {
			return $url;
		}
		$base = untrailingslashit( wp_normalize_path( (string) $up['basedir'] ) );
		$root = untrailingslashit( wp_normalize_path( ABSPATH ) );
		if ( '' === $base || 0 !== strpos( $base . '/', $root . '/' ) ) {
			return '';
		}
		$rel = trim( substr( $base, strlen( $root ) ), '/' );
		return untrailingslashit( site_url( '/' . implode( '/', array_map( 'rawurlencode', explode( '/', $rel ) ) ) ) );
	}

	/**
	 * Fetch a file of the test as a visitor.
	 *
	 * @param string $url Address.
	 * @return array|WP_Error
	 */
	private static function fetch( $url ) {
		return wp_remote_get(
			$url,
			array(
				'timeout'     => self::FETCH_WAIT,
				'redirection' => 0,
				'sslverify'   => false, // The site's own address, only read, as WordPress's own loopback checks.
				'user-agent'  => 'DoctorX Hardening self-check; ' . home_url( '/' ),
			)
		);
	}

	/**
	 * Test one folder. A plain .txt with a word of its own goes beside the test files: only when it comes back (200,
	 * with its word) did the fetch reach this folder on this server, and only then does anything count. Each test file
	 * (.php, .phtml, .phar) prints a word made of two halves: a server that runs it prints them joined. A file is
	 * refused when the answer is 403, 404 or 410, or a 200 that shows the file's own text. Anything else (401, a
	 * redirect, an error, another page) cannot tell. All files are deleted at once.
	 *
	 * @param string $dir Folder.
	 * @param string $url Its web address.
	 * @return string 'refused', 'runs' or 'unknown'.
	 */
	private static function probe_one( $dir, $url ) {
		$fs    = self::fs();
		$stem  = 'drxh-php-probe-' . strtolower( wp_generate_password( 16, false ) );
		$seen  = strtolower( wp_generate_password( 24, false ) );
		$files = array( 'txt' => 'drxh-probe-seen-' . $seen . "\n" );
		$words = array();
		foreach ( array( 'php', 'phtml', 'phar' ) as $ext ) {
			$words[ $ext ] = strtolower( wp_generate_password( 24, false ) );
			$files[ $ext ] = "<?php echo 'drxh-php-' . 'ran-" . $words[ $ext ] . "';\n";
		}
		$state = 'unknown';
		$paths = array();
		foreach ( array_keys( $files ) as $ext ) {
			$paths[] = $dir . '/' . $stem . '.' . $ext;
		}
		self::record( $paths ); // Written down before they exist: a run killed half-way leaves only files on this list.
		try {
			foreach ( $files as $ext => $text ) {
				$path                   = $dir . '/' . $stem . '.' . $ext;
				self::$pending[ $path ] = $path;
				if ( ! $fs->put_contents( $path, $text, 0644 ) ) {
					return 'unknown';
				}
			}
			$res = self::fetch( $url . '/' . $stem . '.txt' );
			if ( is_wp_error( $res ) || 200 !== (int) wp_remote_retrieve_response_code( $res ) || false === strpos( (string) wp_remote_retrieve_body( $res ), 'drxh-probe-seen-' . $seen ) ) {
				return 'unknown'; // The fetch did not reach this folder on this server: nothing can be told.
			}
			$all = 'refused';
			foreach ( $words as $ext => $word ) {
				$res = self::fetch( $url . '/' . $stem . '.' . $ext );
				if ( is_wp_error( $res ) ) {
					$all = 'unknown';
					continue;
				}
				$code = (int) wp_remote_retrieve_response_code( $res );
				$body = (string) wp_remote_retrieve_body( $res );
				if ( false !== strpos( $body, 'drxh-php-ran-' . $word ) ) {
					return 'runs';
				}
				$raw = 200 === $code && false !== strpos( $body, "'ran-" . $word . "'" );
				if ( ! $raw && ! in_array( $code, array( 403, 404, 410 ), true ) ) {
					$all = 'unknown';
				}
			}
			$state = $all;
		} finally {
			foreach ( array_keys( $files ) as $ext ) {
				$path = $dir . '/' . $stem . '.' . $ext;
				if ( file_exists( $path ) ) {
					wp_delete_file( $path );
				}
				if ( file_exists( $path ) ) {
					$fs->delete( $path );
				}
				unset( self::$pending[ $path ] );
			}
			self::record( array(), $paths );
		}
		return $state;
	}

	/**
	 * Keep the list of test files written: add some, take some off (those known to be gone).
	 *
	 * @param string[] $add  Full paths about to be written.
	 * @param string[] $gone Full paths deleted.
	 */
	private static function record( array $add, array $gone = array() ) {
		$list = get_option( self::FILES, array() );
		$list = is_array( $list ) ? $list : array();
		foreach ( $add as $p ) {
			$list[ $p ] = time();
		}
		foreach ( $gone as $p ) {
			if ( ! file_exists( $p ) ) {
				unset( $list[ $p ] );
			}
		}
		if ( $list ) {
			update_option( self::FILES, $list, false );
		} else {
			delete_option( self::FILES );
		}
	}

	/**
	 * Test PHP in folders (only when somebody presses "Check again"): at most MAX_PROBE folders a press, those with no
	 * good answer first. The answers are kept beside the earlier ones, each with its date.
	 *
	 * @param string[] $folders Names.
	 * @return array time, state ('refused', 'runs', 'unknown': of this press), folders (name => state), at, tested.
	 */
	public static function probe_php( array $folders ) {
		$base  = self::base();
		$url   = self::test_url();
		$until = microtime( true ) + self::PRESS_BUDGET;
		$look  = self::last();
		$php   = (array) ( $look['php'] ?? array() );
		$out   = array(
			'time'    => time(),
			'state'   => 'unknown',
			'folders' => (array) ( $php['folders'] ?? array() ),
			'at'      => (array) ( $php['at'] ?? array() ),
			'tested'  => array(),
		);
		if ( '' === $base ) {
			return self::keep_php( $out );
		}
		self::on_shutdown();
		self::sweep();
		$by    = self::php_results( $look );
		$order = array_values( array_unique( array_map( 'strval', $folders ) ) );
		usort(
			$order,
			static function ( $a, $b ) use ( $by ) {
				$ga = 'refused' === ( $by[ $a ]['state'] ?? '' ) && $by[ $a ]['at'] >= time() - self::PHP_AGE ? 1 : 0;
				$gb = 'refused' === ( $by[ $b ]['state'] ?? '' ) && $by[ $b ]['at'] >= time() - self::PHP_AGE ? 1 : 0;
				return $ga === $gb ? strcmp( $a, $b ) : $ga - $gb;
			}
		);
		$states = array();
		foreach ( array_slice( $order, 0, self::MAX_PROBE ) as $name ) {
			$dir = $base . '/' . $name;
			if ( microtime( true ) > $until ) {
				break; // The rest wait for the next press.
			}
			if ( '' === $url ) {
				$state = 'unknown'; // Uploads has no address on this site's own server to test (see test_url()).
			} elseif ( self::fit( $base, $name ) ) {
				$state = self::probe_one( $dir, $url . '/' . rawurlencode( $name ) );
			} else {
				$state = 'unknown';
			}
			$out['folders'][ $name ] = $state;
			$out['at'][ $name ]      = time();
			$out['tested'][]         = $name;
			$states[]                = $state;
			self::keep_php( $out ); // Kept as soon as it is known: a press cut off by PHP's time limit loses nothing.
		}
		if ( in_array( 'runs', $states, true ) ) {
			$out['state'] = 'runs';
		} elseif ( $states && array( 'refused' ) === array_values( array_unique( $states ) ) ) {
			$out['state'] = 'refused';
		}
		return self::keep_php( $out );
	}

	/**
	 * Keep the test's answer with the look.
	 *
	 * @param array $php The answer.
	 * @return array
	 */
	private static function keep_php( array $php ) {
		$look        = self::last();
		$look['php'] = $php;
		update_option( self::OPTION, $look, false );
		return $php;
	}

	/** A file system that writes directly (the test file is the plugin's own, in a folder of uploads). */
	private static function fs() {
		if ( ! class_exists( 'WP_Filesystem_Direct', false ) ) {
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-base.php';
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';
		}
		return new WP_Filesystem_Direct( null );
	}

	/** Once per request: test files still on disk are removed at shutdown. */
	private static function on_shutdown() {
		static $done = false;
		if ( ! $done ) {
			$done = true;
			register_shutdown_function( array( __CLASS__, 'shutdown' ) );
		}
	}

	/** At shutdown: test files still on disk are removed. */
	public static function shutdown() {
		foreach ( self::$pending as $file ) {
			if ( file_exists( $file ) ) {
				wp_delete_file( $file );
			}
		}
		self::$pending = array();
	}

	/**
	 * Remove the test files a killed run left behind: only the paths written down before they were made (older than
	 * STALE, inside uploads, with this test's own names). No folder is listed to find them.
	 */
	public static function sweep() {
		$list = get_option( self::FILES, array() );
		if ( ! is_array( $list ) || ! $list ) {
			return;
		}
		$base = self::base();
		$gone = array();
		foreach ( $list as $path => $at ) {
			$path = (string) $path;
			if ( (int) $at >= time() - self::STALE ) {
				continue; // Maybe a test going on right now.
			}
			if ( '' !== $base && 0 === strpos( wp_normalize_path( $path ), $base . '/' ) && preg_match( '/^drxh-php-probe-[a-z0-9]{16}\.(php|phtml|phar|txt)$/', basename( $path ) ) && is_file( $path ) && ! is_link( $path ) ) {
				wp_delete_file( $path );
			}
			$gone[] = $path;
		}
		self::record( array(), $gone );
	}

	/* ------------------------------------------------------------------ the buttons */

	/**
	 * Capability (a network administrator on a multisite network: Wordfence's list holds for the whole network) and
	 * nonce.
	 *
	 * @param string $do Which button.
	 */
	private static function guard( $do ) {
		if ( ! self::may() ) {
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'drxh_wf_' . $do );
	}

	/**
	 * Back to the section, with a message.
	 *
	 * @param string $msg   Message.
	 * @param string $state success, warning, error.
	 */
	private static function back( $msg, $state = 'success' ) {
		DoctorX_Hardening_Hold::put_for( get_current_user_id(), 'guard_msg', array( 'msg' => (string) $msg, 'state' => (string) $state ), 5 * MINUTE_IN_SECONDS );
		wp_safe_redirect( DoctorX_Hardening_Guard_Admin::url() . '#drx-media-trees' );
		exit;
	}

	/** "Skip these folders in Wordfence's scan". */
	public static function do_skip() {
		self::guard( 'skip' );
		self::back( ...self::skip() );
	}

	/**
	 * Add the lines to Wordfence's list (what the button does).
	 *
	 * @return array Message and its state.
	 */
	public static function skip() {
		if ( ! self::wordfence() ) {
			return array( __( 'Wordfence is not active, so nothing was changed.', 'doctorx-hardening' ), 'warning' );
		}
		$todo = self::to_skip();
		if ( ! $todo ) {
			return array( __( 'There is no folder to skip: nothing was changed.', 'doctorx-hardening' ), 'info' );
		}
		if ( ! self::php_safe( $todo ) ) {
			return array( __( 'Nothing was changed: it is not proven that PHP cannot run in these folders. Switch on the "No PHP in uploads" rule first, then press "Check again".', 'doctorx-hardening' ), 'warning' );
		}
		$old   = self::wf_value();
		$have  = array_map( 'trim', explode( "\n", str_replace( "\r", '', $old ) ) );
		$lines = array();
		foreach ( $todo as $name ) {
			foreach ( self::lines_for( $name ) as $line ) {
				if ( ! in_array( $line, $have, true ) ) {
					$lines[] = $line;
				}
			}
		}
		$new = '' === $old ? implode( "\n", $lines ) : $old . ( "\n" === substr( $old, -1 ) ? '' : "\n" ) . implode( "\n", $lines );
		$was = get_option( self::UNDO, array() );
		$was = is_array( $was ) && isset( $was['lines'] ) ? $was : array();
		if ( ! $was ) {
			$first = $old; // The list before this press: Undo puts it back as it was.
			$all   = $lines;
		} elseif ( array_key_exists( 'new', $was ) && null !== $was['old'] && $was['new'] === $old ) {
			$first = (string) $was['old']; // A second press, the list untouched since the first: Undo goes back to before the first.
			$all   = array_values( array_unique( array_merge( (array) $was['lines'], $lines ) ) );
		} else {
			$first = null; // The list was changed in Wordfence since an earlier press: Undo takes out every line this plugin added.
			$all   = array_values( array_unique( array_merge( (array) $was['lines'], $lines ) ) );
		}
		call_user_func( array( 'wfConfig', 'set' ), self::WF_KEY, $new );
		if ( self::wf_value() !== $new ) {
			return array( __( 'Wordfence did not keep the new list, so nothing was changed.', 'doctorx-hardening' ), 'error' );
		}
		update_option(
			self::UNDO,
			array(
				'old'     => $first,
				'new'     => $new,
				'lines'   => $all,
				'folders' => array_values( array_unique( array_merge( (array) ( $was['folders'] ?? array() ), $todo ) ) ),
				'time'    => time(),
			),
			false
		);
		/* translators: %s: folder names */
		return array( sprintf( __( 'Wordfence\'s scan now skips: %s. Your other lines in its list are as they were. Undo puts the list back.', 'doctorx-hardening' ), implode( ', ', $todo ) ), 'success' );
	}

	/** "Undo". */
	public static function do_undo() {
		self::guard( 'undo' );
		self::back( ...self::undo() );
	}

	/**
	 * Put Wordfence's list back.
	 *
	 * @return array Message and its state.
	 */
	public static function undo() {
		$was = get_option( self::UNDO, array() );
		if ( ! is_array( $was ) || ! isset( $was['lines'] ) || ! array_key_exists( 'new', $was ) ) {
			return array( __( 'There is nothing to undo.', 'doctorx-hardening' ), 'info' );
		}
		if ( ! self::wordfence() ) {
			return array( __( 'Wordfence is not active, so its list cannot be put back now. Undo stays here for when it is.', 'doctorx-hardening' ), 'warning' );
		}
		$now = self::wf_value();
		if ( null !== $was['old'] && $now === $was['new'] ) {
			$back = (string) $was['old']; // Untouched since: the list exactly as it was.
		} else {
			// Changed since in Wordfence: only the lines this plugin added go, everything else stays.
			$ours = array_map( 'strval', (array) $was['lines'] );
			$keep = array();
			foreach ( explode( "\n", $now ) as $line ) {
				if ( ! in_array( trim( $line ), $ours, true ) ) {
					$keep[] = $line;
				}
			}
			$back = implode( "\n", $keep );
		}
		call_user_func( array( 'wfConfig', 'set' ), self::WF_KEY, $back );
		delete_option( self::UNDO );
		return array( __( 'Wordfence\'s list of what its scan skips is back as it was.', 'doctorx-hardening' ), 'success' );
	}

	/** "Check again": look again and test PHP in the folders to skip and in those already skipped. */
	public static function do_php() {
		self::guard( 'php' );
		self::back( ...self::check_again() );
	}

	/**
	 * What "Check again" does.
	 *
	 * @return array Message and its state.
	 */
	public static function check_again() {
		if ( ! self::wordfence() ) {
			return array( __( 'Wordfence is not active, so nothing was checked.', 'doctorx-hardening' ), 'info' );
		}
		$todo = self::to_skip( self::look( true ) );
		$all  = array_values( array_unique( array_merge( $todo, self::skipped() ) ) );
		if ( ! $all ) {
			return array( __( 'No folder needs skipping.', 'doctorx-hardening' ), 'info' );
		}
		$php = self::probe_php( $all );
		if ( 'runs' === $php['state'] ) {
			return array( __( 'Checked: a test file in these folders was run by the server: PHP runs there. Switch on the "No PHP in uploads" rule first (and undo the skipping, if Wordfence skips them already).', 'doctorx-hardening' ), 'error' );
		}
		$safe_todo = ! $todo || self::php_safe( $todo );
		$safe_all  = self::php_safe( $all );
		if ( $todo && $safe_todo ) {
			return array( __( 'Checked: PHP does not run in these folders. The button to skip them in Wordfence\'s scan is below.', 'doctorx-hardening' ), 'success' );
		}
		if ( ! $todo && $safe_all ) {
			return array( __( 'Checked: PHP still does not run in the folders Wordfence skips.', 'doctorx-hardening' ), 'success' );
		}
		if ( count( $php['tested'] ) < count( $all ) && 'refused' === $php['state'] ) {
			/* translators: 1: folders checked now, 2: all folders */
			return array( sprintf( __( 'Checked %1$d of %2$d folders: PHP does not run in them. Press "Check again" for the others.', 'doctorx-hardening' ), count( $php['tested'] ), count( $all ) ), 'warning' );
		}
		return array( $safe_todo ? __( 'Checked, but the test could not tell whether PHP runs in the folders Wordfence skips (the fetch did not reach them on this server, or was asked for a password).', 'doctorx-hardening' ) : __( 'Checked, but the test could not tell whether PHP runs in these folders (the fetch did not reach them on this server, or was asked for a password). The button stays hidden.', 'doctorx-hardening' ), 'warning' );
	}

	/* ------------------------------------------------------------------ the screen */

	/** @var bool The notice was shown in this request (the section then does not say it twice). */
	private static $shown = false;

	/** On this plugin's own screens: very large folders to skip. */
	public static function notice() {
		if ( ! self::wordfence() || ! self::may() || ! DoctorX_Hardening_Admin::notice_screen() ) {
			return;
		}
		$todo = self::to_skip( self::look() );
		if ( ! $todo ) {
			return;
		}
		self::$shown = true;
		echo '<div class="notice notice-warning" id="drx-media-trees-notice">';
		self::block( $todo );
		echo '</div>';
	}

	/**
	 * What happens, what skipping gives up, why it is safe, and the button (or what to do first).
	 *
	 * @param string[] $todo Folders to skip.
	 */
	private static function block( array $todo ) {
		$look = self::last();
		/* translators: %s: folder names */
		echo '<p><strong>' . esc_html( sprintf( __( 'Wordfence\'s scan and very large folders of pictures: %s', 'doctorx-hardening' ), implode( ', ', $todo ) ) ) . '</strong></p>';
		echo '<p>' . esc_html__( 'Wordfence\'s scan walks every folder under uploads and keeps what it has walked in memory. These folders hold a very large number of folders of pictures, so the scan can run out of memory and stop without finishing. Skipping them in Wordfence\'s scan avoids that.', 'doctorx-hardening' ) . '</p>';
		echo '<p>' . esc_html__( 'What you give up: nothing in these folders is looked at by the scan any more. A .php or .htaccess file put there, or a page made to trick people, would not be flagged. That is safe only because PHP cannot run in uploads on this site: a .php file there is refused, never run. One limit: on Apache that reads .htaccess files, an .htaccess put into a skipped folder could switch PHP back on there, and the scan would no longer see it. The rule in the server\'s own settings (not an .htaccess in uploads) is what holds, and an edge firewall (Cloudflare, say) that refuses .php can make the test say "refused" while the server behind it would run PHP.', 'doctorx-hardening' ) . '</p>';
		if ( self::php_safe( $todo, $look ) ) {
			$lines = array();
			foreach ( $todo as $name ) {
				$lines = array_merge( $lines, self::lines_for( $name ) );
			}
			echo '<p>' . esc_html__( 'Test files put in each folder (.php, .phtml, .phar) were refused, so the button below can add these lines to Wordfence\'s "Exclude files from scan" list (your other lines stay as they are, and Undo puts the list back):', 'doctorx-hardening' ) . '<br><code style="white-space:pre-wrap">' . esc_html( implode( "\n", $lines ) ) . '</code></p>';
			self::button( 'skip', __( 'Skip these folders in Wordfence\'s scan', 'doctorx-hardening' ), true );
			return;
		}
		$runs = false;
		foreach ( self::php_results( $look ) as $name => $r ) {
			if ( in_array( $name, $todo, true ) && 'runs' === $r['state'] && $r['at'] >= time() - self::PHP_AGE ) {
				$runs = true;
			}
		}
		if ( $runs ) {
			echo '<p><strong>' . esc_html__( 'A test .php file in these folders was run by the server: PHP runs in uploads on this site.', 'doctorx-hardening' ) . '</strong> ';
		} else {
			echo '<p>';
		}
		echo esc_html__( 'First make sure PHP cannot run in uploads: switch on the "No PHP in uploads" rule (under "Server rules" on the Sign-in and server tab, put in place by you or your web host), then press "Check again". It puts small test files in each folder, fetches them as a visitor and deletes them at once. The button to skip the folders shows once every test file is refused.', 'doctorx-hardening' ) . '</p>';
		self::button( 'php', __( 'Check again', 'doctorx-hardening' ) );
	}

	/**
	 * A button of this section.
	 *
	 * @param string $do      Which.
	 * @param string $label   Its words.
	 * @param bool   $primary The main button.
	 */
	private static function button( $do, $label, $primary = false ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="margin:0 0 1em"><input type="hidden" name="action" value="' . esc_attr( 'drxh_wf_' . $do ) . '">';
		wp_nonce_field( 'drxh_wf_' . $do );
		echo '<button class="button' . ( $primary ? ' button-primary' : '' ) . '" id="' . esc_attr( 'drx-wf-' . $do ) . '">' . esc_html( $label ) . '</button></form>';
	}

	/**
	 * In the self-check section of the Sign-in and server tab. Nothing at all without Wordfence; on a multisite network
	 * only for network administrators.
	 */
	public static function section() {
		if ( ! self::wordfence() || ! self::may() ) {
			return;
		}
		$todo = self::to_skip( self::look() );
		$undo = get_option( self::UNDO, array() );
		$undo = is_array( $undo ) && ! empty( $undo['folders'] ) ? $undo : array();
		if ( ! $todo && ! $undo ) {
			return;
		}
		echo '<h3 id="drx-media-trees">' . esc_html__( 'Wordfence\'s scan and large folders of pictures', 'doctorx-hardening' ) . '</h3>';
		if ( $todo && ! self::$shown ) {
			self::block( $todo );
		} elseif ( $todo ) {
			echo '<p>' . esc_html__( 'See the note at the top of this page.', 'doctorx-hardening' ) . '</p>';
		}
		if ( $undo ) {
			$folders = array_map( 'strval', (array) $undo['folders'] );
			/* translators: 1: folder names, 2: date */
			echo '<p>' . esc_html( sprintf( __( 'Wordfence\'s scan skips %1$s (added by this plugin on %2$s). Nothing in them is looked at by the scan.', 'doctorx-hardening' ), implode( ', ', $folders ), wp_date( get_option( 'date_format' ), (int) ( $undo['time'] ?? time() ) ) ) ) . '</p>';
			$by = self::php_results();
			foreach ( $folders as $f ) {
				if ( 'runs' === ( $by[ $f ]['state'] ?? '' ) ) {
					/* translators: %s: folder name */
					echo '<p id="drx-wf-runs"><strong>' . esc_html( sprintf( __( 'Problem: the last test found that PHP runs in %s, which Wordfence skips. Put the "No PHP in uploads" rule in place, or press Undo.', 'doctorx-hardening' ), $f ) ) . '</strong></p>';
				}
			}
			if ( ! self::php_safe( $folders ) ) {
				echo '<p id="drx-wf-stale"><strong>' . esc_html__( 'The test that PHP cannot run in the skipped folders is more than 7 days old (or could not tell). Press "Check again" to test them now.', 'doctorx-hardening' ) . '</strong></p>';
				if ( ! $todo || self::php_safe( $todo ) ) {
					self::button( 'php', __( 'Check again', 'doctorx-hardening' ) );
				}
			}
			self::button( 'undo', __( 'Undo', 'doctorx-hardening' ) );
		}
	}
}
