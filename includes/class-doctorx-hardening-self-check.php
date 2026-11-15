<?php
/**
 * The daily self-check (idea from BuyRealty, logic only). Two questions, asked of the site itself over its own
 * address, the way a stranger would ask:
 *
 *   1. Private folders. DoctorX products keep private files in folders under uploads that hold an .htaccess "deny"
 *      (and an index file). That file works only on Apache with overrides allowed: on nginx, or Apache without
 *      AllowOverride, the files are open to anyone who has the address. A harmless probe file is put in each such
 *      folder, fetched without any cookie, and deleted again at once. 403 or 404 is right; the probe's own words
 *      coming back is a finding, with the lines for nginx and Apache that close the folder.
 *   2. A shared cache in front of the site. A proxy or CDN set to "cache assets" or "cache everything" can keep an
 *      answer under its address alone, whatever Cache-Control and cookies say: a file meant for one signed-in
 *      person is then given to the next visitor. A private probe (it answers only with a one-time cookie, and says
 *      Cache-Control: private, no-store) is fetched once with the cookie and once without. The private words, or a
 *      cache HIT, coming back to the fetch without the cookie is a finding.
 *
 * With the Cloudflare token Hardening already keeps, the zone's cache rules are read too (read only).
 *
 * Rules that apply:
 *   - Only reads. Nothing here changes the web server, .htaccess files, Cloudflare or any other setting. The only
 *     thing written is the probe file, which is deleted every time, and this check's own result.
 *   - A site that cannot reach its own address (loopback blocked) skips the check quietly, and the screen says so
 *     once.
 *   - Switch it off with the filter doctorx_hardening_self_check (return false).
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Self_Check {

	/** The last result (not loaded on every page). */
	const OPTION = 'doctorx_hardening_self_check';

	/** The private probe of the moment: its token, the hash of its cookie and its words. Lives two minutes. */
	const PROBE = 'drxh_cache_probe';

	/** The cookie that opens the private probe. */
	const COOKIE = 'drxh_cache_probe';

	/** At most this many private folders are probed in one run. */
	const MAX_FOLDERS = 25;

	/** At most this many folders are looked into by the scan of uploads, in all (a big uploads tree costs no more). */
	const MAX_SCAN = 1000;

	/** One run at a time (the daily job and "Check now" never overlap): the start time of the run going on. */
	const LOCK = 'doctorx_hardening_self_check_lock';

	/** A lock older than this was left by a run that died. */
	const LOCK_AGE = 900;

	/** A probe file older than this (seconds) was left by a run that was killed: the next run removes it. */
	const STALE = 600;

	/** @var string[] Probe files on disk right now: removed at shutdown too, when PHP dies in the middle of a fetch. */
	private static $pending = array();

	/** @var bool The lock is this request's own. */
	private static $locked = false;

	/** @var int Folders looked into by the last scan. */
	private static $scanned = 0;

	/** @var string[] Top-level folders of uploads the scan leaves alone without listing them (very large trees). */
	private static $prune = array();

	/** A folder with more names than this is a very large tree: the scan does not go into it (it is never read whole). */
	const MAX_NAMES = 20000;

	public static function init() {
		add_action( 'doctorx_hardening_daily', array( __CLASS__, 'daily' ) );
		add_action( 'init', array( __CLASS__, 'maybe_answer_probe' ), 0 );
		if ( is_admin() ) {
			add_action( 'admin_post_drxh_self_check', array( __CLASS__, 'run_now' ) );
			add_action( 'admin_notices', array( __CLASS__, 'notice' ) );
		}
	}

	/** Is the check on? On unless a filter says no. */
	public static function enabled() {
		/**
		 * The daily self-check of private folders and shared caching. Return false to switch it off.
		 *
		 * @param bool $on On.
		 */
		return (bool) apply_filters( 'doctorx_hardening_self_check', true );
	}

	/** The daily job. */
	public static function daily() {
		if ( self::enabled() ) {
			self::run();
		}
	}

	/** "Check now" on the screen. */
	public static function run_now() {
		if ( ! current_user_can( DoctorX_Hardening_Admin::CAP ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'doctorx-hardening' ) );
		}
		check_admin_referer( 'drxh_self_check' );
		self::run();
		wp_safe_redirect( DoctorX_Hardening_Guard_Admin::url() . '#drx-self-check' );
		exit;
	}

	/** @return array The last result: time, reachable, note, folders, cache, cf. */
	public static function last() {
		$r = get_option( self::OPTION, array() );
		return is_array( $r ) ? $r : array();
	}

	/* ------------------------------------------------------------------ the run */

	/**
	 * Ask both questions and keep the answer.
	 *
	 * @return array The result as kept.
	 */
	public static function run() {
		if ( ! self::lock() ) {
			return self::last(); // Another run is going on: it keeps its own result.
		}
		try {
			return self::run_locked();
		} finally {
			self::unlock();
		}
	}

	/**
	 * Take the lock, or false when another run holds it. A lock older than LOCK_AGE was left by a run that died. The
	 * row holds the time the run started. It is added with a plain INSERT (refused when the row is there), or taken
	 * over with one UPDATE that matches only the time just read: the database changes it for one run only, so two runs
	 * starting at the same instant do not both run (add_option() reads first and then writes, and a run that deleted
	 * an old lock could delete the one another run had just added).
	 *
	 * @return bool
	 */
	private static function lock() {
		global $wpdb;
		$now   = (string) time();
		$quiet = $wpdb->suppress_errors(); // Refused when the row is there: expected.
		// One INSERT the database refuses when the row is there: the only way two runs cannot both take the lock (no WordPress function does that).
		$added = $wpdb->insert( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$wpdb->options,
			array(
				'option_name'  => self::LOCK,
				'option_value' => $now,
				'autoload'     => 'no',
			)
		);
		$wpdb->suppress_errors( $quiet );
		wp_cache_delete( self::LOCK, 'options' );
		self::forget_missing_note( self::LOCK );
		if ( 1 !== $added ) {
			$held = (string) get_option( self::LOCK, '' );
			if ( '' === $held || (int) $held > time() - self::LOCK_AGE ) {
				return false;
			}
			// One UPDATE that matches only the time just read: the database changes it for one run only.
			$taken = $wpdb->update( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
				$wpdb->options,
				array( 'option_value' => $now ),
				array(
					'option_name'  => self::LOCK,
					'option_value' => $held,
				)
			);
			wp_cache_delete( self::LOCK, 'options' );
			self::forget_missing_note( self::LOCK );
			if ( 1 !== $taken ) {
				return false;
			}
		}
		self::$locked = true;
		self::on_shutdown();
		return true;
	}

	/**
	 * Forget the object cache's note that the lock row was missing, so the next read asks the database. The row is
	 * written with $wpdb, which does not update that note (its value is forgotten with wp_cache_delete() beside each
	 * write).
	 *
	 * @param string $option Row name.
	 */
	private static function forget_missing_note( $option ) {
		$missing = wp_cache_get( 'notoptions', 'options' );
		if ( is_array( $missing ) && isset( $missing[ $option ] ) ) {
			unset( $missing[ $option ] );
			wp_cache_set( 'notoptions', $missing, 'options' );
		}
	}

	/** Give the lock back (also at shutdown, when PHP dies in the middle of a run). */
	public static function unlock() {
		if ( self::$locked ) {
			self::$locked = false;
			delete_option( self::LOCK );
		}
	}

	/** Once per request: remove what a run that dies leaves (probe files, the lock). */
	private static function on_shutdown() {
		static $done = false;
		if ( ! $done ) {
			$done = true;
			register_shutdown_function( array( __CLASS__, 'shutdown' ) );
		}
	}

	/** At shutdown: probe files still on disk are removed, the lock is given back. */
	public static function shutdown() {
		foreach ( self::$pending as $file ) {
			if ( file_exists( $file ) ) {
				wp_delete_file( $file );
			}
		}
		self::$pending = array();
		self::unlock();
	}

	/** @return array The run, with the lock held. */
	private static function run_locked() {
		$out = array(
			'time'      => time(),
			'reachable' => true,
			'note'      => '',
			'folders'   => array(),
			'cache'     => array(),
			'cf'        => array(),
		);
		$cache = self::cache_check();
		if ( 'unreachable' === $cache['state'] ) {
			// One plain note, nothing else: without its own address the site cannot ask either question.
			$out['reachable'] = false;
			$out['note']      = $cache['detail'];
			update_option( self::OPTION, $out, false );
			return $out;
		}
		$out['cache']   = $cache;
		$out['folders'] = self::folder_check();
		$out['cf']      = self::cloudflare_cache_rules();
		update_option( self::OPTION, $out, false );
		return $out;
	}

	/** @return int How many findings the result holds. */
	public static function findings( array $r ) {
		$n = 0;
		foreach ( (array) ( $r['folders'] ?? array() ) as $f ) {
			if ( 'open' === ( $f['state'] ?? '' ) ) {
				++$n;
			}
		}
		if ( 'shared' === ( $r['cache']['state'] ?? '' ) ) {
			++$n;
		}
		return $n;
	}

	/**
	 * A fetch of the site's own address, as a stranger: no cookies but the ones given, no redirects followed.
	 *
	 * @param string $url     Address on this site.
	 * @param array  $cookies Name => value.
	 * @return array|WP_Error
	 */
	private static function fetch( $url, array $cookies = array() ) {
		return wp_remote_get(
			$url,
			array(
				'timeout'     => 10,
				'redirection' => 0,
				'cookies'     => $cookies, // No "no-cache" asked for: a cache must answer as it answers a visitor.
				'sslverify'   => false, // The site's own address, only read: as WordPress's own loopback checks, a certificate the server itself cannot check is no reason to skip.
				'user-agent'  => 'DoctorX Hardening self-check; ' . home_url( '/' ),
			)
		);
	}

	/* ------------------------------------------------------------------ 2. shared cache */

	/**
	 * Answer the private probe, when this request is one. Only while a check runs (two minutes at most), only for
	 * its own token: any other request goes on as usual.
	 */
	public static function maybe_answer_probe() {
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		if ( false === strpos( $uri, 'drxh' ) ) {
			return; // Every other request: one string search, nothing more.
		}
		$token = '';
		if ( preg_match( '#[?&]' . self::PROBE . '=([a-z0-9]{20,40})(?:&|$)#', $uri, $m ) || preg_match( '#/drxh-cache-probe-([a-z0-9]{20,40})\.js(?:\?|$)#', $uri, $m ) ) {
			$token = $m[1];
		}
		if ( '' === $token ) {
			return;
		}
		$p = get_transient( self::PROBE );
		if ( ! is_array( $p ) || ! isset( $p['token'], $p['hash'], $p['words'] ) || ! hash_equals( (string) $p['token'], $token ) ) {
			return;
		}
		$cookie = isset( $_COOKIE[ self::COOKIE ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ self::COOKIE ] ) ) : '';
		$good   = '' !== $cookie && '' !== (string) $p['hash'] && hash_equals( (string) $p['hash'], hash( 'sha256', $cookie ) );
		if ( $good ) {
			$p['hash'] = ''; // The cookie opens the probe once: used up now.
			set_transient( self::PROBE, $p, 2 * MINUTE_IN_SECONDS );
		}
		status_header( $good ? 200 : 403 );
		header( 'Content-Type: text/plain; charset=utf-8' );
		header( 'Cache-Control: private, no-store, max-age=0' );
		header( 'Vary: Cookie' );
		header( 'X-Content-Type-Options: nosniff' );
		header( 'X-Robots-Tag: noindex' );
		echo $good ? esc_html( (string) $p['words'] ) : 'private';
		exit;
	}

	/**
	 * Fetch the private probe with its cookie, then without.
	 *
	 * @return array state ('unreachable', 'ok', 'shared', 'unknown'), detail, address.
	 */
	public static function cache_check() {
		$token = strtolower( wp_generate_password( 24, false ) );
		$words = 'drxh-private-' . strtolower( wp_generate_password( 20, false ) );
		// Two addresses: a page address (what "cache everything" keeps) and a script address (what "cache assets" keeps).
		$addresses = array(
			add_query_arg( self::PROBE, $token, home_url( '/' ) ),
			home_url( '/drxh-cache-probe-' . $token . '.js' ),
		);
		$result = array(
			'state'   => 'unknown',
			'detail'  => '',
			'address' => '',
		);
		$tested = 0;
		foreach ( $addresses as $i => $url ) {
			// A new one-time cookie for each address: the probe answers it once, then it is used up.
			$secret = wp_generate_password( 32, false );
			set_transient(
				self::PROBE,
				array(
					'token' => $token,
					'hash'  => hash( 'sha256', $secret ),
					'words' => $words,
				),
				2 * MINUTE_IN_SECONDS
			);
			$signed = self::fetch( $url, array( self::COOKIE => $secret ) );
			if ( is_wp_error( $signed ) ) {
				if ( 0 === $i ) {
					delete_transient( self::PROBE );
					return array(
						/* translators: %s: the error message */
						'detail'  => sprintf( __( 'This site could not reach its own address (%s), so the daily self-check of private folders and shared caching was skipped. Many hosts block a site from calling itself; nothing was changed.', 'doctorx-hardening' ), $signed->get_error_message() ),
						'state'   => 'unreachable',
						'address' => '',
					);
				}
				continue;
			}
			if ( 200 !== (int) wp_remote_retrieve_response_code( $signed ) || false === strpos( (string) wp_remote_retrieve_body( $signed ), $words ) ) {
				continue; // The probe never got to WordPress at this address (the server answered by itself): it cannot tell.
			}
			++$tested;
			$anon = self::fetch( $url );
			if ( is_wp_error( $anon ) ) {
				continue;
			}
			if ( self::leaked( $anon, $words ) ) {
				delete_transient( self::PROBE );
				return array(
					'state'   => 'shared',
					'detail'  => __( 'Your proxy or CDN caches by address alone: a private answer fetched with a cookie was given to a visitor without one. Switch off "cache assets" or "cache everything" for files that need a sign-in or a cookie (or have it respect Cache-Control: private and no-store).', 'doctorx-hardening' ),
					'address' => 0 === $i ? 'page' : 'script',
				);
			}
		}
		delete_transient( self::PROBE );
		if ( $tested ) {
			$result['state']  = 'ok';
			$result['detail'] = __( 'A private answer was not given to a visitor without the cookie.', 'doctorx-hardening' );
		} else {
			$result['detail'] = __( 'The private probe did not reach WordPress (a cache or the server answered first), so shared caching could not be checked.', 'doctorx-hardening' );
		}
		return $result;
	}

	/**
	 * Did the fetch without the cookie get what only the cookie should get?
	 *
	 * @param array  $res   The answer without the cookie.
	 * @param string $words The private words.
	 * @return bool
	 */
	public static function leaked( $res, $words ) {
		if ( false !== strpos( (string) wp_remote_retrieve_body( $res ), (string) $words ) ) {
			return true;
		}
		foreach ( array( 'cf-cache-status', 'x-cache', 'x-proxy-cache', 'x-litespeed-cache', 'x-cache-status' ) as $h ) {
			$v = wp_remote_retrieve_header( $res, $h );
			$v = is_array( $v ) ? implode( ' ', $v ) : (string) $v;
			if ( false !== stripos( $v, 'hit' ) ) {
				return true; // Kept from the fetch with the cookie: the proxy stored a "no-store" answer.
			}
		}
		return false;
	}

	/* ------------------------------------------------------------------ 1. private folders */

	/**
	 * The private folders: what DoctorX products name through the filter, and every folder under uploads (three
	 * levels down) that holds an .htaccess with a deny.
	 *
	 * @return string[] Absolute paths, without a trailing slash.
	 */
	public static function private_folders() {
		$up            = wp_upload_dir( null, false );
		$base          = untrailingslashit( wp_normalize_path( (string) $up['basedir'] ) );
		self::$scanned = 0;
		if ( '' === $base || ! is_dir( $base ) ) {
			return array();
		}
		/**
		 * Private folders a DoctorX product (or any plugin) keeps, to be checked every day: each must refuse the web.
		 * Only folders really inside uploads are taken (not uploads itself, not a link that points out of it).
		 *
		 * @param string[] $folders Absolute paths inside uploads.
		 */
		$named = array();
		foreach ( (array) apply_filters( 'doctorx_hardening_private_folders', array() ) as $dir ) {
			$dir = is_string( $dir ) ? self::inside_uploads( $dir, $base ) : '';
			if ( '' !== $dir ) {
				$named[] = $dir;
			}
		}
		$found       = array();
		$left        = self::MAX_SCAN;
		self::$prune = DoctorX_Hardening_Media_Trees::known_large(); // Very large trees of pictures: never listed.
		self::scan( $base, 0, $found, $left, microtime( true ) + 5 );
		self::$scanned = self::MAX_SCAN - $left;
		$scanned       = array();
		foreach ( $found as $dir ) {
			$dir = self::inside_uploads( $dir, $base );
			if ( '' !== $dir ) {
				$scanned[] = $dir;
			}
		}
		sort( $scanned );
		// What a product names comes first: the scan's finds fill what is left of the run's share.
		return array_slice( array_values( array_unique( array_merge( $named, $scanned ) ) ), 0, self::MAX_FOLDERS );
	}

	/** @return int Folders looked into by the last scan of uploads. */
	public static function scanned() {
		return self::$scanned;
	}

	/**
	 * The folder as a path under uploads, or '' when it is not really inside uploads (after links and ".." are
	 * resolved), or is uploads itself. A probe file is only ever written in such a folder.
	 *
	 * @param string $dir  A folder.
	 * @param string $base Uploads (normalized, no trailing slash).
	 * @return string
	 */
	private static function inside_uploads( $dir, $base ) {
		$real_base = realpath( $base );
		$real      = '' !== $dir ? realpath( $dir ) : false;
		if ( false === $real_base || false === $real || ! is_dir( $real ) ) {
			return '';
		}
		$real_base = untrailingslashit( wp_normalize_path( $real_base ) );
		$real      = untrailingslashit( wp_normalize_path( $real ) );
		if ( $real === $real_base || 0 !== strpos( $real, $real_base . '/' ) ) {
			return '';
		}
		return $base . substr( $real, strlen( $real_base ) );
	}

	/**
	 * Does an .htaccess refuse the whole folder? A deny inside <Files>, <FilesMatch>, <Limit> or <If> refuses only
	 * some files or some requests (such a folder is public on purpose); a deny in a comment refuses nothing.
	 *
	 * @param string $text The .htaccess.
	 * @return bool
	 */
	public static function denies_all( $text ) {
		$text = (string) preg_replace( '/^\s*#.*$/m', '', (string) $text );
		$text = (string) preg_replace( '#<\s*(FilesMatch|Files|LimitExcept|Limit|ElseIf|Else|If|LocationMatch|Location)\b[^>]*>.*?<\s*/\s*\1\s*>#is', '', $text );
		return (bool) preg_match( '/^\s*(require\s+all\s+denied|deny\s+from\s+all)\b/im', $text );
	}

	/**
	 * Look for folders holding an .htaccess with a deny.
	 *
	 * @param string   $dir   Folder.
	 * @param int      $depth How deep below uploads.
	 * @param string[] $out   Found folders.
	 * @param int      $left  Folders the scan may still look into (a big uploads tree costs no more than this).
	 * @param float    $until The scan stops at this moment.
	 */
	private static function scan( $dir, $depth, array &$out, &$left, $until ) {
		if ( $left <= 0 || microtime( true ) > $until ) {
			$left = min( $left, 0 );
			return;
		}
		--$left;
		if ( $depth > 0 && is_file( $dir . '/.htaccess' ) && filesize( $dir . '/.htaccess' ) < 65536 && self::denies_all( (string) self::fs()->get_contents( $dir . '/.htaccess' ) ) ) {
			$out[] = $dir;
			return; // A closed folder's own subfolders are closed with it.
		}
		if ( $depth >= 3 || count( $out ) >= self::MAX_FOLDERS ) {
			return;
		}
		$list = is_readable( $dir ) ? self::names( $dir ) : array(
			'names' => false,
			'all'   => true,
		);
		if ( ! $list['all'] && $depth > 0 ) {
			return; // More names than MAX_NAMES: a very large tree, not a place for private folders.
		}
		$items = $list['names'];
		if ( ! is_array( $items ) ) {
			return;
		}
		$seen = 0;
		foreach ( $items as $name ) {
			if ( '.' === $name[0] || ! is_dir( $dir . '/' . $name ) || is_link( $dir . '/' . $name ) ) {
				continue;
			}
			if ( 0 === $depth && preg_match( '/^\d{4}$/', $name ) ) {
				continue; // The media library's year folders hold no private folders.
			}
			if ( 0 === $depth && in_array( $name, self::$prune, true ) ) {
				continue; // A very large tree of pictures: left alone before it is listed.
			}
			if ( ++$seen > 200 || $left <= 0 ) {
				break;
			}
			self::scan( $dir . '/' . $name, $depth + 1, $out, $left, $until );
		}
	}

	/**
	 * The names in a folder, sorted, read one at a time and at most MAX_NAMES of them (a folder is never read whole
	 * into memory).
	 *
	 * @param string $dir Folder.
	 * @return array names (string[], or false when it cannot be read), all (false when there were more).
	 */
	private static function names( $dir ) {
		$dh = is_dir( $dir ) && is_readable( $dir ) ? opendir( $dir ) : false;
		if ( false === $dh ) {
			return array(
				'names' => false,
				'all'   => true,
			);
		}
		$names = array();
		$all   = true;
		while ( true ) { // One name at a time.
			$name = readdir( $dh );
			if ( false === $name ) {
				break;
			}
			if ( count( $names ) >= self::MAX_NAMES ) {
				$all = false;
				break;
			}
			$names[] = (string) $name;
		}
		closedir( $dh );
		sort( $names, SORT_STRING ); // The order scandir() gave.
		return array(
			'names' => $names,
			'all'   => $all,
		);
	}

	/**
	 * The web address of a folder, or '' when it has none (outside uploads).
	 *
	 * @param string $dir Absolute path.
	 * @return string
	 */
	public static function folder_url( $dir ) {
		$dir = untrailingslashit( wp_normalize_path( $dir ) );
		$up  = wp_upload_dir( null, false );
		foreach ( array( array( (string) $up['basedir'], (string) $up['baseurl'] ) ) as $pair ) {
			$root = untrailingslashit( wp_normalize_path( $pair[0] ) );
			if ( '' !== $root && ( $dir === $root || 0 === strpos( $dir . '/', $root . '/' ) ) ) {
				$rel = ltrim( substr( $dir, strlen( $root ) ), '/' );
				return trailingslashit( untrailingslashit( $pair[1] ) . ( '' !== $rel ? '/' . implode( '/', array_map( 'rawurlencode', explode( '/', $rel ) ) ) : '' ) );
			}
		}
		return '';
	}

	/** A file system that writes directly (the probe file is the plugin's own, in a folder the plugins already write to). */
	private static function fs() {
		if ( ! class_exists( 'WP_Filesystem_Direct', false ) ) {
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-base.php';
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';
		}
		return new WP_Filesystem_Direct( null );
	}

	/**
	 * Probe every private folder.
	 *
	 * @return array[] One per folder: path, url, state ('closed', 'open', 'unknown'), code, fix (nginx, apache).
	 */
	public static function folder_check() {
		$fs  = self::fs();
		$out = array();
		self::on_shutdown();
		foreach ( self::private_folders() as $dir ) {
			self::sweep( $dir );
			$url  = self::folder_url( $dir );
			$row  = array(
				'path'  => $dir,
				'url'   => $url,
				'state' => 'unknown',
				'code'  => 0,
				'fix'   => array(),
			);
			$name = 'drxh-probe-' . strtolower( wp_generate_password( 16, false ) ) . '.txt';
			$file = $dir . '/' . $name;
			$text = 'drxh-probe-' . strtolower( wp_generate_password( 24, false ) );
			if ( '' === $url ) {
				$out[] = $row; // No address: cannot tell.
				continue;
			}
			self::$pending[ $file ] = $file; // Removed at shutdown too, if PHP dies in the middle of the fetch.
			if ( ! $fs->put_contents( $file, $text . "\n", 0644 ) ) {
				unset( self::$pending[ $file ] );
				$out[] = $row; // Not writable: cannot tell.
				continue;
			}
			try {
				$res = self::fetch( $url . $name );
			} finally {
				wp_delete_file( $file );
				if ( file_exists( $file ) ) {
					$fs->delete( $file );
				}
				unset( self::$pending[ $file ] );
			}
			if ( ! is_wp_error( $res ) ) {
				$code        = (int) wp_remote_retrieve_response_code( $res );
				$row['code'] = $code;
				if ( $code >= 200 && $code < 300 && false !== strpos( (string) wp_remote_retrieve_body( $res ), $text ) ) {
					$row['state'] = 'open';
					$row['fix']   = DoctorX_Hardening_Server_Rules::private_folder( $dir, (string) wp_parse_url( $url, PHP_URL_PATH ) );
				} elseif ( in_array( $code, array( 401, 403, 404, 410 ), true ) ) {
					$row['state'] = 'closed';
				}
			}
			$out[] = $row;
		}
		return $out;
	}

	/**
	 * Remove the probe files a killed run left in a folder (older than STALE; only this check's own names).
	 *
	 * @param string $dir A private folder.
	 */
	private static function sweep( $dir ) {
		foreach ( (array) glob( $dir . '/drxh-probe-*.txt', GLOB_NOSORT ) as $file ) {
			if ( is_string( $file ) && preg_match( '/^drxh-probe-[a-z0-9]{16}\.txt$/', basename( $file ) ) && is_file( $file ) && ! is_link( $file ) && (int) filemtime( $file ) < time() - self::STALE ) {
				wp_delete_file( $file );
			}
		}
	}

	/* ------------------------------------------------------------------ Cloudflare (read only) */

	/**
	 * With the Cloudflare token Hardening keeps: the zone's cache rules that make answers cacheable. Read only (GET).
	 *
	 * @return array read (bool), rules (descriptions of rules that switch caching on), error.
	 */
	public static function cloudflare_cache_rules() {
		if ( ! class_exists( 'DoctorX_Hardening_Cloudflare' ) || ! DoctorX_Hardening_Cloudflare::connected() ) {
			return array();
		}
		$zone = DoctorX_Hardening_Cloudflare::site_zone();
		if ( '' === $zone ) {
			return array();
		}
		$p = DoctorX_Hardening_Cloudflare::phase( $zone, 'http_request_cache_settings' );
		if ( ! $p['ok'] ) {
			return array(
				'read'  => false,
				'rules' => array(),
				'error' => (string) $p['errors'],
			);
		}
		$rules = array();
		foreach ( (array) ( $p['set']['rules'] ?? array() ) as $r ) {
			if ( ! is_array( $r ) || ( isset( $r['enabled'] ) && ! $r['enabled'] ) || 'set_cache_settings' !== ( $r['action'] ?? '' ) ) {
				continue;
			}
			if ( ! empty( $r['action_parameters']['cache'] ) ) {
				$rules[] = '' !== (string) ( $r['description'] ?? '' ) ? (string) $r['description'] : (string) ( $r['expression'] ?? '' );
			}
		}
		return array(
			'read'  => true,
			'rules' => array_slice( $rules, 0, 20 ),
			'error' => '',
		);
	}

	/* ------------------------------------------------------------------ the screen */

	/** On this plugin's own screens: the last run found something. */
	public static function notice() {
		if ( ! current_user_can( DoctorX_Hardening_Admin::CAP ) || ! DoctorX_Hardening_Admin::notice_screen() ) {
			return;
		}
		$n = self::findings( self::last() );
		if ( ! $n ) {
			return;
		}
		/* translators: %d: number of problems */
		$text = sprintf( _n( 'The daily self-check found %d problem. See "Self-check" on the Sign-in and server tab.', 'The daily self-check found %d problems. See "Self-check" on the Sign-in and server tab.', $n, 'doctorx-hardening' ), $n );
		echo '<div class="notice notice-warning" id="drx-self-check-notice"><p><a href="' . esc_url( DoctorX_Hardening_Guard_Admin::url() . '#drx-self-check' ) . '">' . esc_html( $text ) . '</a></p></div>';
	}

	/** The section on the Sign-in and server tab. */
	public static function section() {
		$r = self::last();
		echo '<h2 id="drx-self-check">' . esc_html__( 'Self-check', 'doctorx-hardening' ) . '</h2>';
		echo '<p class="description" style="max-width:760px">' . esc_html__( 'Once a day the site asks itself two things over its own address, as a visitor would: do the private folders of your DoctorX products refuse the web, and does a proxy or CDN in front of the site give one person\'s private answer to the next visitor? It only reads: nothing on the server or at Cloudflare is changed. The small probe file it puts in each private folder is deleted at once.', 'doctorx-hardening' ) . '</p>';
		if ( ! self::enabled() ) {
			echo '<p>' . esc_html__( 'Switched off on this site by other code (the filter doctorx_hardening_self_check).', 'doctorx-hardening' ) . '</p>';
		} elseif ( empty( $r['time'] ) ) {
			echo '<p>' . esc_html__( 'Not run yet. It runs with the daily job, or now with the button below.', 'doctorx-hardening' ) . '</p>';
		} else {
			/* translators: %s: date and time */
			echo '<p>' . esc_html( sprintf( __( 'Last run: %s.', 'doctorx-hardening' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $r['time'] ) ) ) . '</p>';
			if ( empty( $r['reachable'] ) ) {
				echo '<p id="drx-self-check-unreachable">' . esc_html( (string) $r['note'] ) . '</p>';
			} else {
				self::section_cache( $r );
				self::section_folders( $r );
			}
		}
		DoctorX_Hardening_Media_Trees::section(); // Only with Wordfence active.
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="drxh_self_check">';
		wp_nonce_field( 'drxh_self_check' );
		echo '<p><button class="button">' . esc_html__( 'Check now', 'doctorx-hardening' ) . '</button></p></form>';
	}

	/** @param array $r The last result. */
	private static function section_cache( array $r ) {
		$c = (array) ( $r['cache'] ?? array() );
		echo '<h3>' . esc_html__( 'Shared caching', 'doctorx-hardening' ) . '</h3>';
		echo '<p' . ( 'shared' === ( $c['state'] ?? '' ) ? '><strong>' . esc_html__( 'Problem:', 'doctorx-hardening' ) . '</strong> ' : '>' ) . esc_html( (string) ( $c['detail'] ?? '' ) ) . '</p>';
		$cf = (array) ( $r['cf'] ?? array() );
		if ( isset( $cf['read'] ) && ! $cf['read'] ) {
			/* translators: %s: Cloudflare's answer */
			echo '<p>' . esc_html( sprintf( __( 'The Cloudflare cache rules could not be read with the saved token (%s). It needs the "Cache Rules: Read" permission for that.', 'doctorx-hardening' ), (string) $cf['error'] ) ) . '</p>';
		} elseif ( ! empty( $cf['rules'] ) ) {
			echo '<p>' . esc_html__( 'Cloudflare cache rules of this zone that make answers cacheable (read only, for you to look at):', 'doctorx-hardening' ) . '</p><ul>';
			foreach ( (array) $cf['rules'] as $name ) {
				echo '<li><code>' . esc_html( (string) $name ) . '</code></li>';
			}
			echo '</ul>';
		} elseif ( isset( $cf['read'] ) ) {
			echo '<p>' . esc_html__( 'The Cloudflare zone has no cache rule that makes answers cacheable.', 'doctorx-hardening' ) . '</p>';
		}
	}

	/** @param array $r The last result. */
	private static function section_folders( array $r ) {
		$rows = (array) ( $r['folders'] ?? array() );
		echo '<h3>' . esc_html__( 'Private folders', 'doctorx-hardening' ) . '</h3>';
		if ( ! $rows ) {
			echo '<p>' . esc_html__( 'No private folders were found under uploads.', 'doctorx-hardening' ) . '</p>';
			return;
		}
		echo '<ul>';
		foreach ( $rows as $f ) {
			$where = (string) ( $f['url'] ? wp_parse_url( (string) $f['url'], PHP_URL_PATH ) : $f['path'] );
			if ( 'open' === $f['state'] ) {
				/* translators: %s: folder address */
				echo '<li><strong>' . esc_html( sprintf( __( 'Open to the web: %s', 'doctorx-hardening' ), $where ) ) . '</strong> ' . esc_html__( 'A file put there was fetched by a visitor. Have your web host add these lines, then reload the web server:', 'doctorx-hardening' );
				echo '<br>' . esc_html__( 'nginx (in this site\'s server { } block):', 'doctorx-hardening' ) . '<br><code>' . esc_html( (string) $f['fix']['nginx'] ) . '</code>';
				echo '<br>' . esc_html__( 'Apache (in the server\'s own settings, when .htaccess files are not read):', 'doctorx-hardening' ) . '<br><code style="white-space:pre-wrap">' . esc_html( (string) $f['fix']['apache'] ) . '</code></li>';
			} elseif ( 'closed' === $f['state'] ) {
				/* translators: 1: folder address, 2: HTTP status */
				echo '<li>' . esc_html( sprintf( __( 'Closed: %1$s (answered %2$d).', 'doctorx-hardening' ), $where, (int) $f['code'] ) ) . '</li>';
			} else {
				/* translators: %s: folder address */
				echo '<li>' . esc_html( sprintf( __( 'Could not tell: %s.', 'doctorx-hardening' ), $where ) ) . '</li>';
			}
		}
		echo '</ul>';
	}
}
