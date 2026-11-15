<?php
/**
 * "Where visitors come from" (0.15.0, Feature Map row s7.048), off until the owner switches it on, on
 * Settings → Hardening → Where visitors come from.
 *
 * The top cities and countries of the site's visitors over the last 7 and 30 days. Each visitor is placed by the
 * visitor's own address (DoctorX_Hardening_Guard::ip(): behind a proxy the owner named, the address the proxy passes on)
 * in DB-IP's free "IP to City Lite" file. The owner downloads that file by pressing a button, and again to update it:
 * nothing is fetched otherwise, and nothing on a website set up not to send. It is kept in the uploads folder, in a
 * folder closed to the web, under a random name.
 *
 * Only the city and the country are kept, as counts per day (one row per day, 31 days). No address, no visitor record
 * and nothing that names a person. To count a visitor once a day, the visitor's browser is given a cookie that holds
 * only the day's date (the same for everybody). Known crawlers, the site's own requests (the server itself, WordPress's
 * own background requests), sign-in and dashboard requests are not counted.
 *
 * Review 1: a visitor is counted by one small request the page makes to the site's own admin-ajax.php, once a day (while
 * the browser has no cookie of the day). So a page served from a page cache is counted as well, and the pages
 * themselves give no cookie and stay the same for everybody. The look-up is made after that small answer is sent where
 * the server allows it (PHP-FPM and LiteSpeed). One request at a time adds to the counts (a lock), so no visit is lost.
 *
 * While it is off (the default, also on an updating site) nothing is added: no hook on visitors' pages, no row, no file.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Places {

	/** The settings row: on, and the file the owner downloaded (autoloaded, read from the loaded options only). */
	const OPTION = 'doctorx_hardening_places';

	/** One row per day of counts (not autoloaded), the date (Ymd, the site's time zone) after it. */
	const DAY = 'doctorx_hardening_places_day_';

	/** The list of days that have a row (not autoloaded). */
	const DAYS = 'doctorx_hardening_places_days';

	/** The counts' lock: this row is there while nobody is counting (not autoloaded). Only one request can delete it. */
	const FREE = 'doctorx_hardening_places_free';

	/** A random mark of the request that holds the lock, to tell a holder that stopped (not autoloaded). */
	const HELD = 'doctorx_hardening_places_held';

	/** The cookie that holds only the day's date. */
	const COOKIE = 'drxh_counted';

	/** The admin-ajax.php action of the small request that counts a visitor (review 1). */
	const AJAX = 'drxh_places_count';

	/** The tab of Settings → Hardening. */
	const TAB = 'places';

	/** Days kept. */
	const KEEP = 31;

	/** Places kept in one day's row (a day with more counts the rest under their country only). */
	const MAX_PLACES = 3000;

	/** Visitors counted from one address (IPv6: its /64) before a pause of RATE_WINDOW seconds (0.15.2). */
	const RATE_MAX    = 30;
	const RATE_WINDOW = 300;

	/** DB-IP's free city file, by month. */
	const SOURCE = 'https://download.db-ip.com/free/dbip-city-lite-%s.mmdb.gz';

	/** @var array|null The settings of this request. */
	private static $settings = null;

	/** @var array|null The visitor to place after the page is sent. */
	private static $pending = null;

	/** @return array on, file, at (when downloaded), built (the file's own date), size, month. */
	public static function defaults() {
		return array(
			'on'    => 0,
			'file'  => '',
			'at'    => 0,
			'built' => 0,
			'size'  => 0,
			'month' => '',
		);
	}

	/**
	 * The saved settings. Read from the options WordPress has already loaded: a site where this was never saved pays no
	 * query and writes nothing.
	 *
	 * @return array
	 */
	public static function settings() {
		if ( null !== self::$settings ) {
			return self::$settings;
		}
		$all   = wp_load_alloptions();
		$saved = isset( $all[ self::OPTION ] ) ? get_option( self::OPTION, array() ) : array();
		$saved = is_array( $saved ) ? array_intersect_key( $saved, self::defaults() ) : array();
		$s     = array_merge( self::defaults(), $saved );
		$s['on']   = empty( $s['on'] ) ? 0 : 1;
		$s['file'] = preg_match( '/^dbip-city-lite-[A-Za-z0-9]{24}\.mmdb$/', (string) $s['file'] ) ? (string) $s['file'] : '';
		self::$settings = $s;
		return $s;
	}

	/** Save (loaded with the site's other settings, so later reads cost nothing). */
	public static function save( array $s ) {
		$s = array_intersect_key( array_merge( self::settings(), $s ), self::defaults() );
		update_option( self::OPTION, $s, true );
		self::$settings = null;
	}

	/** Forget what was read in this request (a check that switches sites, or changes the row). */
	public static function forget() {
		self::$settings = null;
		self::$pending  = null;
	}

	/** @return bool Switched on. */
	public static function on() {
		return ! empty( self::settings()['on'] );
	}

	public static function init() {
		if ( ! self::on() || '' === self::path() ) {
			return; // Off, or no city file yet: nothing is added.
		}
		add_action( 'wp_enqueue_scripts', array( __CLASS__, 'script' ), 99 );
		add_action( 'wp_ajax_nopriv_' . self::AJAX, array( __CLASS__, 'counted' ) );
		add_action( 'wp_ajax_' . self::AJAX, array( __CLASS__, 'counted' ) );
	}

	/** Admin-post handlers (dashboard only). */
	public static function admin_init() {
		foreach ( array( 'save', 'download', 'delete' ) as $do ) {
			add_action( 'admin_post_drxh_places_' . $do, array( __CLASS__, 'do_' . $do ) );
		}
		if ( self::on() ) {
			add_action( 'admin_init', array( __CLASS__, 'policy_text' ) ); // Review 2: the cookie in the suggested privacy text.
		}
	}

	/** A paragraph for the suggested text of the site's privacy policy (Settings → Privacy), while counting is on. */
	public static function policy_text() {
		if ( function_exists( 'wp_add_privacy_policy_content' ) ) {
			wp_add_privacy_policy_content( 'DoctorX Hardening', wp_kses_post( '<p>' . __( 'To count where visitors come from, this site looks up the city and the country of your IP address in a city database kept on its own server. Only the city and the country are counted, per day, for 31 days. Your IP address is not kept, and nothing that names you. To count you once a day, your browser keeps a cookie (drxh_counted) that holds only the date, for up to two days.', 'doctorx-hardening' ) . '</p>' ) );
		}
	}

	/* ------------------------------------------------------------------ the file */

	/** @return string The folder of the city file (in uploads, closed to the web). */
	public static function dir() {
		$up = wp_upload_dir( null, false );
		return trailingslashit( $up['basedir'] ) . 'doctorx-hardening-places';
	}

	/** @return string The city file in use, or '' (none yet, or it went missing). */
	public static function path() {
		$name = (string) self::settings()['file'];
		if ( '' === $name ) {
			return '';
		}
		$path = self::dir() . '/' . $name;
		return is_file( $path ) ? $path : '';
	}

	/**
	 * Is a file a city database this card can read? Its own description (at its very end, so a file cut short has none)
	 * says it is a city database, and its size fits what it says it holds.
	 *
	 * @param string $path File.
	 * @return array|null Its description, or null.
	 */
	public static function check_file( $path ) {
		if ( ! is_file( $path ) || filesize( $path ) < 64 ) {
			return null;
		}
		$meta = DoctorX_Hardening_Activity_Geo::mmdb_lookup( $path, '', true );
		if ( ! is_array( $meta ) || empty( $meta['database_type'] ) || ! preg_match( '/city/i', (string) $meta['database_type'] ) ) {
			return null;
		}
		$tree = (int) ( (int) $meta['record_size'] * 2 / 8 ) * (int) $meta['node_count'];
		if ( ! in_array( (int) ( isset( $meta['ip_version'] ) ? $meta['ip_version'] : 0 ), array( 4, 6 ), true ) || (int) $meta['file_size'] < $tree + 16 + 1 ) {
			return null;
		}
		return $meta;
	}

	/** @return string The address of the month's file. */
	public static function source( $month ) {
		return sprintf( self::SOURCE, $month );
	}

	/**
	 * Download DB-IP's city file, only when the owner presses the button: this month's, or last month's when this
	 * month's is not out yet. A file that is broken or cut short is not kept: the file before stays.
	 *
	 * @return true|WP_Error
	 */
	public static function download() {
		if ( ! DoctorX_Hardening_Activity_Forward::may_send() ) {
			return new WP_Error( 'drxh_places', __( 'This website is set up not to send to outside services, so the city database was not downloaded. The file before is kept.', 'doctorx-hardening' ) );
		}
		require_once ABSPATH . 'wp-admin/includes/file.php';
		$dir = self::dir();
		if ( ! wp_mkdir_p( $dir ) ) {
			return new WP_Error( 'drxh_places', __( 'The folder for the city database could not be made in the uploads folder. The file before is kept.', 'doctorx-hardening' ) );
		}
		self::close_dir( $dir );
		self::leftovers( $dir );
		$tmp   = null;
		$month = '';
		foreach ( array( wp_date( 'Y-m', null, new DateTimeZone( 'UTC' ) ), wp_date( 'Y-m', strtotime( 'first day of last month', time() ), new DateTimeZone( 'UTC' ) ) ) as $m ) {
			$got = download_url( self::source( $m ), 600 );
			if ( ! is_wp_error( $got ) ) {
				$tmp   = $got;
				$month = $m;
				break;
			}
		}
		if ( null === $tmp ) {
			return new WP_Error( 'drxh_places', __( 'The city database could not be downloaded just now. The file before is kept.', 'doctorx-hardening' ) );
		}
		$free = function_exists( 'disk_free_space' ) ? disk_free_space( $dir ) : false;
		if ( is_numeric( $free ) && $free < 4 * filesize( $tmp ) ) {
			wp_delete_file( $tmp );
			return new WP_Error( 'drxh_places', __( 'There is not enough room on the server for the city database. The file before is kept.', 'doctorx-hardening' ) );
		}
		$name = 'dbip-city-lite-' . wp_generate_password( 24, false ) . '.mmdb';
		$new  = $dir . '/' . $name;
		// The download is gzip: unpacked as it is copied (a file that is not packed is copied as it is).
		$ok = copy( 'compress.zlib://' . $tmp, $new );
		wp_delete_file( $tmp );
		$meta = $ok ? self::check_file( $new ) : null;
		if ( ! $meta ) {
			if ( file_exists( $new ) ) {
				wp_delete_file( $new );
			}
			return new WP_Error( 'drxh_places', __( 'The city database that came back did not look right (broken or cut short), so it was not kept. The file before is kept.', 'doctorx-hardening' ) );
		}
		$old = self::path();
		self::save(
			array(
				'file'  => $name,
				'at'    => time(),
				'built' => isset( $meta['build_epoch'] ) ? (int) $meta['build_epoch'] : 0,
				'size'  => (int) filesize( $new ),
				'month' => $month,
			)
		);
		if ( '' !== $old && $old !== $new && file_exists( $old ) ) {
			wp_delete_file( $old );
		}
		return true;
	}

	/**
	 * What a download cut off by the server left (the half written city file, WordPress's temporary download): removed
	 * at the next press of the button once it is an hour old, so a download still under way is left alone. The file in
	 * use stays.
	 *
	 * @param string $dir The folder of the city file.
	 */
	private static function leftovers( $dir ) {
		$keep  = self::path();
		$files = array_merge( (array) glob( $dir . '/dbip-city-lite-*.mmdb' ), self::temp_leftovers() );
		foreach ( $files as $f ) {
			if ( is_string( $f ) && $f !== $keep && is_file( $f ) && time() - (int) filemtime( $f ) > HOUR_IN_SECONDS ) {
				wp_delete_file( $f );
			}
		}
	}

	/** @return string[] WordPress's temporary downloads of the city file (in the server's temporary folder). */
	private static function temp_leftovers() {
		return (array) glob( get_temp_dir() . 'dbip-city-lite-*.tmp' );
	}

	/** The folder's door: closed to the web on Apache and LiteSpeed, no list of files elsewhere (the name is random). */
	private static function close_dir( $dir ) {
		if ( file_exists( $dir . '/index.php' ) && file_exists( $dir . '/.htaccess' ) ) {
			return;
		}
		$fs = self::fs();
		$fs->put_contents( $dir . '/.htaccess', "Require all denied\nDeny from all\n", 0644 );
		$fs->put_contents( $dir . '/index.php', "<?php\n// Silence.\n", 0644 );
	}

	/** WordPress's own direct file access (the city file itself is written by PHP on this server, as these are). */
	private static function fs() {
		if ( ! class_exists( 'WP_Filesystem_Direct', false ) ) {
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-base.php';
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';
		}
		return new WP_Filesystem_Direct( null );
	}

	/** The city file, its folder and every day's counts go (the delete button and uninstall). */
	public static function delete_all() {
		self::lock(); // A count under way ends first.
		$dir = self::dir();
		if ( is_dir( $dir ) ) {
			foreach ( (array) glob( $dir . '/dbip-city-lite-*.mmdb' ) as $f ) {
				if ( is_string( $f ) && is_file( $f ) ) {
					wp_delete_file( $f );
				}
			}
			foreach ( array( $dir . '/.htaccess', $dir . '/index.php' ) as $f ) {
				if ( file_exists( $f ) ) {
					wp_delete_file( $f );
				}
			}
			self::fs()->rmdir( $dir );
		}
		// A temporary download that a cut-off download left, once it is an hour old (one still under way is left alone).
		foreach ( self::temp_leftovers() as $f ) {
			if ( is_string( $f ) && is_file( $f ) && time() - (int) filemtime( $f ) > HOUR_IN_SECONDS ) {
				wp_delete_file( $f );
			}
		}
		$days = self::fresh( self::DAYS );
		foreach ( is_array( $days ) ? $days : array() as $d ) {
			if ( is_string( $d ) && preg_match( '/^\d{8}$/', $d ) ) {
				delete_option( self::DAY . $d );
			}
		}
		delete_option( self::DAYS );
		delete_option( self::OPTION );
		delete_option( self::FREE );
		delete_option( self::HELD );
		self::forget();
	}

	/* ------------------------------------------------------------------ counting */

	/** @return string Today in the site's time zone (Ymd). */
	public static function today() {
		return wp_date( 'Ymd' );
	}

	/**
	 * Is the request's browser one that is not counted: a known crawler, a monitor or script, or WordPress itself?
	 *
	 * @param string $agent The browser's name.
	 * @return bool
	 */
	public static function not_a_visitor( $agent ) {
		$a = strtolower( trim( (string) $agent ) );
		if ( '' === $a || 0 === strpos( $a, 'wordpress/' ) ) {
			return true; // No name, or WordPress's own requests (cron, loopback, the site health check).
		}
		if ( preg_match( '/bot\b|bot\/|crawl|spider|slurp|scan|monitor|uptime|pingdom|headless|lighthouse|curl\/|wget\/|python|go-http|java\/|okhttp|libwww|httpclient|feed|preview/', $a ) ) {
			return true;
		}
		foreach ( DoctorX_Hardening_Probe_Ban::crawler_words() as $w ) {
			if ( false !== strpos( $a, $w ) ) {
				return true;
			}
		}
		foreach ( array_keys( DoctorX_Hardening_Activity_Origin::AI_AGENTS ) as $re ) {
			if ( preg_match( $re, $a ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Is an address the server itself (loopback, the server's own address)?
	 *
	 * @param string $ip Address.
	 * @return bool
	 */
	public static function own_address( $ip ) {
		if ( DoctorX_Hardening_Guard::in_list( $ip, '127.0.0.0/8 ::1/128' ) ) {
			return true;
		}
		$server = isset( $_SERVER['SERVER_ADDR'] ) ? DoctorX_Hardening_Guard::plain( sanitize_text_field( wp_unslash( $_SERVER['SERVER_ADDR'] ) ) ) : ''; // Checked as one address.
		return '' !== $server && DoctorX_Hardening_Guard::plain( $ip ) === $server;
	}

	/**
	 * The name of the cookie of the day: on a network each site has its own, so a visitor counted on one site is
	 * counted on another site of it as well (a subfolder network shares one cookie path).
	 *
	 * @return string
	 */
	public static function cookie() {
		return is_multisite() ? self::COOKIE . '_' . get_current_blog_id() : self::COOKIE;
	}

	/** @return bool A visitor's page that counts: a page of the site read with GET (no feed, 404, preview or dashboard). */
	public static function page_counts() {
		if ( is_admin() || wp_doing_ajax() || wp_doing_cron() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || ( defined( 'WP_CLI' ) && WP_CLI ) || is_feed() || is_robots() || is_trackback() || is_404() || is_preview() || ( function_exists( 'is_favicon' ) && is_favicon() ) ) {
			return false;
		}
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : '';
		return 'GET' === $method;
	}

	/**
	 * A visitor's page (wp_enqueue_scripts): a few words of script that ask the site's own address to count the visitor
	 * while the browser has no cookie of the day. The page is the same for everybody, so a page cache can keep it and
	 * the visitor is counted all the same.
	 */
	public static function script() {
		if ( ! self::page_counts() ) {
			return;
		}
		$url = admin_url( 'admin-ajax.php?action=' . self::AJAX, 'relative' );
		// The request carries no credentials (no cookie, no sign-in): on a host that asks for a password on
		// /wp-admin/, the browser does not ask the visitor for one (review 2). So the page keeps the cookie of the day
		// itself, after any answer: it holds the date of the site's day (in the site's time zone, so a visitor in
		// another time zone is counted once a day of the site too), and the page asks no more that day. An answer other
		// than 204 (a visitor who is not counted, or counting stopped and a cache the site cannot empty still keeps this
		// page) ends the asking the same way.
		$name = self::cookie();
		$path = COOKIEPATH ? COOKIEPATH : '/';
		$zone = wp_timezone_string();
		$mins = (int) round( wp_timezone()->getOffset( new DateTimeImmutable( 'now' ) ) / 60 );
		$js   = '(function(d,w){var n=' . wp_json_encode( $name ) . ',t="";'
			. 'try{t=new Intl.DateTimeFormat("en-CA",{timeZone:' . wp_json_encode( $zone ) . ',year:"numeric",month:"2-digit",day:"2-digit"}).format(new Date()).replace(/\\D/g,"");}catch(x){}'
			. 'if(8!==t.length){var u=new Date(Date.now()+' . $mins . '*60000);t=String(u.getUTCFullYear()*10000+(u.getUTCMonth()+1)*100+u.getUTCDate());}'
			. 'if((" "+d.cookie.replace(/;\\s*/g," ")+" ").indexOf(" "+n+"="+t+" ")>-1||!w.fetch){return;}'
			. 'w.fetch(' . wp_json_encode( $url ) . ',{method:"POST",credentials:"omit",keepalive:true,cache:"no-store"}).then(function(){'
			. 'd.cookie=n+"="+t+";path="+' . wp_json_encode( $path ) . '+";max-age=172800;samesite=lax"+("https:"===w.location.protocol?";secure":"");'
			. '}).catch(function(){});})(document,window);';
		wp_register_script( 'drxh-places', false, array(), DOCTORX_HARDENING_VERSION, array( 'in_footer' => true ) );
		wp_enqueue_script( 'drxh-places' );
		wp_add_inline_script( 'drxh-places', $js );
	}

	/**
	 * The small request of a visitor's page (admin-ajax.php, POST): the cookie of the day is given, the answer (no
	 * content) is sent, then the visitor is placed and counted. Not counted: a browser counted today already, known
	 * crawlers and scripts, the site's own requests, and a request from another website.
	 */
	public static function counted() {
		nocache_headers();
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : '';
		$today  = self::today();
		$had    = isset( $_COOKIE[ self::cookie() ] ) && is_string( $_COOKIE[ self::cookie() ] ) ? sanitize_key( wp_unslash( $_COOKIE[ self::cookie() ] ) ) : '';
		$agent  = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
		$ip     = DoctorX_Hardening_Guard::ip();
		if ( 'POST' !== $method || $had === $today || ! self::same_site() || headers_sent() ) {
			wp_die( '', '', array( 'response' => 204 ) );
		}
		if ( self::not_a_visitor( $agent ) || '' === $ip || self::own_address( $ip ) || ! self::rate_ok( $ip ) ) {
			// Not counted (a crawler that runs scripts, the site sees its own address, as behind a proxy on this server
			// that was not named, or too many from one address): an answer other than 204 tells the page to ask no
			// more today (review 2).
			wp_die( '', '', array( 'response' => 200 ) );
		}
		setcookie(
			self::cookie(),
			$today,
			array(
				'expires'  => ( new DateTimeImmutable( 'tomorrow', wp_timezone() ) )->getTimestamp(),
				'path'     => COOKIEPATH ? COOKIEPATH : '/',
				'domain'   => COOKIE_DOMAIN ? COOKIE_DOMAIN : '',
				'secure'   => is_ssl(),
				'httponly' => false, // The page's script reads it: it holds only the date.
				'samesite' => 'Lax',
			)
		);
		self::$pending = array( 'ip' => $ip, 'day' => $today );
		add_action( 'shutdown', array( __CLASS__, 'after_page' ), 1000 );
		wp_die( '', '', array( 'response' => 204 ) );
	}

	/**
	 * Whether one more visitor may be counted from this address now (0.15.2). A browser is counted once a day by its
	 * cookie, so only a script that drops the cookie asks more often: it cannot swell the counts or keep the site busy.
	 * Only a keyed hash of the address is kept, for RATE_WINDOW seconds: the address itself is not kept.
	 *
	 * @param string $ip The visitor's address.
	 * @return bool
	 */
	private static function rate_ok( $ip ) {
		$key = 'doctorx_hardening_places_rl_' . substr( wp_hash( DoctorX_Hardening_Guard::key( $ip ), 'nonce' ), 0, 20 );
		$n   = (int) get_transient( $key );
		if ( $n >= self::RATE_MAX ) {
			return false;
		}
		set_transient( $key, $n + 1, self::RATE_WINDOW );
		return true;
	}

	/** @return bool The small request came from a page of this site (a browser says so in Origin and Sec-Fetch-Site). */
	private static function same_site() {
		$fetch = isset( $_SERVER['HTTP_SEC_FETCH_SITE'] ) ? sanitize_key( wp_unslash( $_SERVER['HTTP_SEC_FETCH_SITE'] ) ) : '';
		if ( '' !== $fetch && 'same-origin' !== $fetch ) {
			return false;
		}
		$origin = isset( $_SERVER['HTTP_ORIGIN'] ) ? esc_url_raw( wp_unslash( $_SERVER['HTTP_ORIGIN'] ) ) : '';
		if ( '' === $origin || 'null' === $origin ) {
			return true;
		}
		return strtolower( (string) wp_parse_url( $origin, PHP_URL_HOST ) ) === strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
	}

	/** After the small answer: it is sent first where the server allows it, then the visitor is placed and counted. */
	public static function after_page() {
		if ( null === self::$pending ) {
			return;
		}
		$p             = self::$pending;
		self::$pending = null;
		if ( function_exists( 'fastcgi_finish_request' ) ) {
			fastcgi_finish_request();
		} elseif ( function_exists( 'litespeed_finish_request' ) ) {
			litespeed_finish_request();
		}
		self::count( $p['ip'], $p['day'] );
	}

	/**
	 * Where an address is, as the card keeps it.
	 *
	 * @param string $ip Address.
	 * @return array cc (country code, '' unknown), city (English name, '' unknown), country and city in the site's
	 *               language when the file has them.
	 */
	public static function place( $ip ) {
		$out  = array( 'cc' => '', 'city' => '', 'country_label' => '', 'city_label' => '' );
		$path = self::path();
		$ip   = DoctorX_Hardening_Guard::plain( $ip );
		if ( '' === $path || '' === $ip ) {
			return $out;
		}
		$r = DoctorX_Hardening_Activity_Geo::mmdb_lookup( $path, $ip );
		if ( ! is_array( $r ) ) {
			return $out;
		}
		// The site's language: the small request runs in admin-ajax.php, where a signed-in visitor's profile language
		// would be used otherwise (review 2).
		$lang = strtolower( substr( (string) get_locale(), 0, 2 ) );
		$name = static function ( $x, $want ) {
			if ( ! is_array( $x ) || empty( $x['names'] ) || ! is_array( $x['names'] ) ) {
				return '';
			}
			if ( '' !== $want && isset( $x['names'][ $want ] ) && is_string( $x['names'][ $want ] ) ) {
				return $x['names'][ $want ];
			}
			return isset( $x['names']['en'] ) && is_string( $x['names']['en'] ) ? $x['names']['en'] : '';
		};
		$cc = isset( $r['country']['iso_code'] ) && is_string( $r['country']['iso_code'] ) ? strtoupper( $r['country']['iso_code'] ) : '';
		if ( ! preg_match( '/^[A-Z]{2}$/', $cc ) ) {
			return $out;
		}
		$clean = static function ( $v ) {
			return mb_substr( trim( wp_strip_all_tags( (string) $v ) ), 0, 80 );
		};
		$out['cc']            = $cc;
		$out['city']          = isset( $r['city'] ) ? $clean( $name( $r['city'], 'en' ) ) : '';
		$out['country_label'] = isset( $r['country'] ) ? $clean( $name( $r['country'], $lang ) ) : '';
		$out['city_label']    = isset( $r['city'] ) ? $clean( $name( $r['city'], $lang ) ) : '';
		return $out;
	}

	/**
	 * Count one visitor of a day: one more for the visitor's city and country. Only those are kept.
	 *
	 * @param string $ip  The visitor's address (looked up here, then forgotten).
	 * @param string $day Ymd.
	 */
	public static function count( $ip, $day ) {
		if ( ! preg_match( '/^\d{8}$/', (string) $day ) ) {
			return;
		}
		$pl = self::place( $ip );
		// One request at a time adds to the counts, so two visits at the same moment are both counted.
		if ( ! self::lock() ) {
			return;
		}
		try {
			$key = self::DAY . $day;
			$row = self::fresh( $key );
			$new = ! is_array( $row );
			$row = $new ? array() : $row;
			$row = array_merge( array( 'n' => 0, 'c' => array(), 'p' => array(), 'l' => array() ), $row );
			$cc  = $pl['cc'];
			$pk  = '' !== $cc ? $cc . '|' . $pl['city'] : '';
			if ( '' !== $pk && ! isset( $row['p'][ $pk ] ) && count( $row['p'] ) >= self::MAX_PLACES ) {
				$pk = $cc . '|';
			}
			++$row['n'];
			$row['c'][ $cc ] = ( isset( $row['c'][ $cc ] ) ? (int) $row['c'][ $cc ] : 0 ) + 1;
			$row['p'][ $pk ] = ( isset( $row['p'][ $pk ] ) ? (int) $row['p'][ $pk ] : 0 ) + 1;
			if ( '' !== $cc && '' !== $pl['country_label'] ) {
				$row['l'][ $cc ] = $pl['country_label'];
			}
			// Only for the city's own line: a city past the places a day keeps is counted under its country (review 2).
			if ( '' !== $pl['city'] && $cc . '|' . $pl['city'] === $pk && '' !== $pl['city_label'] && $pl['city_label'] !== $pl['city'] ) {
				$row['l'][ $pk ] = $pl['city_label'];
			}
			if ( $new ) {
				add_option( $key, $row, '', false );
				self::note_day( (string) $day );
			} else {
				update_option( $key, $row, false );
			}
		} finally {
			self::unlock();
		}
	}

	/**
	 * Take the counts' lock: the request that deletes the free row holds it (a database deletes a row once), and writes
	 * its random mark. When the free row is missing and the mark does not change (a holder that stopped half way, for 3
	 * seconds, or a lock not made yet, for 1 second), a waiting request writes its own mark, waits a moment and holds the
	 * lock only if its mark is still there: of several waiting requests, only the last to write holds it.
	 *
	 * A count holds the lock for a few milliseconds. A waiting request asks again after a pause that grows to a tenth of
	 * a second, and gives up after 10 seconds, so a holder that stopped does not keep the server's workers and its
	 * database busy (review 2).
	 *
	 * @return bool Taken (false after 10 seconds, or when the city file is gone).
	 */
	private static function lock() {
		$until = microtime( true ) + 10;
		$seen  = null;
		$since = 0.0;
		$nap   = 10000;
		while ( microtime( true ) < $until ) {
			if ( delete_option( self::FREE ) ) {
				update_option( self::HELD, wp_generate_password( 16, false ), false );
				return true;
			}
			clearstatcache();
			if ( '' === self::path() ) {
				return false; // Deleted meanwhile: nothing to count.
			}
			$held = (string) self::fresh( self::HELD );
			if ( $held !== $seen ) {
				$seen  = $held;
				$since = microtime( true );
			} elseif ( microtime( true ) - $since > ( '' === $held ? 1 : 3 ) ) {
				$mine = 'taken-' . wp_generate_password( 16, false );
				update_option( self::HELD, $mine, false );
				usleep( 300000 );
				if ( self::fresh( self::HELD ) === $mine && null === self::fresh( self::FREE ) ) {
					return true;
				}
				$seen = null;
				continue;
			}
			usleep( wp_rand( (int) ( $nap / 2 ), $nap ) );
			$nap = min( 100000, $nap * 2 );
		}
		return false;
	}

	/**
	 * A row as the database has it now (another request may have changed it since this one read it).
	 *
	 * @param string $name Option name.
	 * @return mixed The value, or null.
	 */
	private static function fresh( $name ) {
		wp_cache_delete( $name, 'options' );
		$not = wp_cache_get( 'notoptions', 'options' );
		if ( is_array( $not ) && isset( $not[ $name ] ) ) {
			unset( $not[ $name ] );
			wp_cache_set( 'notoptions', $not, 'options' );
		}
		return get_option( $name, null );
	}

	/** Give the counts' lock back. */
	private static function unlock() {
		wp_cache_delete( self::FREE, 'options' );
		add_option( self::FREE, '1', '', false );
	}

	/** A new day's row: noted in the list of days, and rows older than the kept days go. */
	private static function note_day( $day ) {
		$days   = self::fresh( self::DAYS );
		$days   = is_array( $days ) ? array_values( array_filter( $days, 'is_string' ) ) : array();
		$days[] = $day;
		$days   = array_values( array_unique( $days ) );
		$oldest = wp_date( 'Ymd', strtotime( '-' . ( self::KEEP - 1 ) . ' days', time() ) );
		$kept   = array();
		foreach ( $days as $d ) {
			if ( preg_match( '/^\d{8}$/', $d ) && strcmp( $d, $oldest ) >= 0 ) {
				$kept[] = $d;
			} elseif ( preg_match( '/^\d{8}$/', $d ) ) {
				delete_option( self::DAY . $d );
			}
		}
		sort( $kept );
		update_option( self::DAYS, $kept, false );
	}

	/**
	 * The counts of the last days (today among them).
	 *
	 * @param int $days 7 or 30.
	 * @return array n (visitors), c (country code => n), p ("CC|City" => n), l (labels).
	 */
	public static function totals( $days ) {
		$out  = array( 'n' => 0, 'c' => array(), 'p' => array(), 'l' => array() );
		$list = get_option( self::DAYS, array() );
		$from = wp_date( 'Ymd', strtotime( '-' . ( max( 1, (int) $days ) - 1 ) . ' days', time() ) );
		foreach ( is_array( $list ) ? $list : array() as $d ) {
			if ( ! is_string( $d ) || ! preg_match( '/^\d{8}$/', $d ) || strcmp( $d, $from ) < 0 ) {
				continue;
			}
			$row = get_option( self::DAY . $d, null );
			if ( ! is_array( $row ) ) {
				continue;
			}
			$out['n'] += isset( $row['n'] ) ? (int) $row['n'] : 0;
			foreach ( array( 'c', 'p' ) as $k ) {
				foreach ( isset( $row[ $k ] ) && is_array( $row[ $k ] ) ? $row[ $k ] : array() as $what => $n ) {
					$out[ $k ][ (string) $what ] = ( isset( $out[ $k ][ (string) $what ] ) ? $out[ $k ][ (string) $what ] : 0 ) + (int) $n;
				}
			}
			if ( isset( $row['l'] ) && is_array( $row['l'] ) ) {
				$out['l'] = array_merge( $out['l'], $row['l'] );
			}
		}
		return $out;
	}

	/**
	 * The top places of a total, most visitors first (then by name).
	 *
	 * @param array  $t    totals().
	 * @param string $kind 'c' countries, 'p' cities.
	 * @param int    $max  How many.
	 * @return array[] { key, label, n }
	 */
	public static function top( array $t, $kind, $max = 10 ) {
		$rows = array();
		foreach ( $t[ $kind ] as $key => $n ) {
			$rows[] = array( 'key' => (string) $key, 'label' => self::label( (string) $key, $kind, $t['l'] ), 'n' => (int) $n );
		}
		usort(
			$rows,
			static function ( $a, $b ) {
				return $b['n'] === $a['n'] ? strcmp( $a['label'], $b['label'] ) : $b['n'] - $a['n'];
			}
		);
		return array_slice( $rows, 0, $max );
	}

	/** A place's name on the card ("Unknown" for an address the file does not place). */
	public static function label( $key, $kind, array $labels ) {
		$unknown = __( 'Unknown', 'doctorx-hardening' );
		if ( '' === $key ) {
			return $unknown;
		}
		$cc      = substr( $key, 0, 2 );
		$country = isset( $labels[ $cc ] ) ? (string) $labels[ $cc ] : $cc;
		if ( 'c' === $kind ) {
			return $country;
		}
		$city = (string) substr( $key, 3 );
		$city = isset( $labels[ $key ] ) ? (string) $labels[ $key ] : $city;
		/* translators: 1: a city, 2: its country */
		return sprintf( __( '%1$s, %2$s', 'doctorx-hardening' ), '' !== $city ? $city : $unknown, $country );
	}

	/* ------------------------------------------------------------------ the card */

	public static function url( $args = array() ) {
		return add_query_arg( array_merge( array( 'page' => DoctorX_Hardening_Admin::SLUG, 'tab' => self::TAB ), $args ), admin_url( 'options-general.php' ) );
	}

	private static function guard( $do ) {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'drxh_places_' . $do );
	}

	private static function back( $msg, $state = 'success' ) {
		DoctorX_Hardening_Hold::put_for( get_current_user_id(), 'places_msg', array( 'msg' => (string) $msg, 'state' => (string) $state ), 5 * MINUTE_IN_SECONDS );
		wp_safe_redirect( self::url() );
		exit;
	}

	/** @return bool Visitors' pages carry the small script (switched on, with a city file). */
	public static function counting() {
		return self::on() && '' !== self::path();
	}

	/**
	 * Pages kept by a page cache follow a change: they carry the small script from when counting starts, and no longer
	 * once it stops (WP Super Cache, W3 Total Cache and LiteSpeed Cache are emptied, as for content policy reports).
	 *
	 * @param bool $was counting() before the change.
	 */
	public static function caches_follow( $was ) {
		self::forget();
		clearstatcache();
		if ( (bool) $was !== self::counting() ) {
			DoctorX_Hardening_Csp::empty_page_caches();
		}
	}

	/**
	 * The plugin is switched off: kept pages stop asking to count (each site of a network that counts).
	 *
	 * @param bool $network_wide Switched off for the whole network.
	 */
	public static function deactivated( $network_wide = false ) {
		if ( ! $network_wide || ! is_multisite() ) {
			if ( self::counting() ) {
				DoctorX_Hardening_Csp::empty_page_caches();
			}
			return;
		}
		foreach ( get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) as $site_id ) {
			switch_to_blog( (int) $site_id );
			self::forget();
			if ( self::counting() ) {
				DoctorX_Hardening_Csp::empty_page_caches();
			}
			restore_current_blog();
		}
		self::forget();
	}

	/** The switch. */
	public static function do_save() {
		self::guard( 'save' );
		$was = self::counting();
		$on = check_admin_referer( 'drxh_places_save' ) && isset( $_POST['drxh_places_on'] ) && '1' === sanitize_key( wp_unslash( $_POST['drxh_places_on'] ) ) ? 1 : 0;
		self::save( array( 'on' => $on ) );
		self::caches_follow( $was );
		self::back( $on ? __( 'Counting where visitors come from is on.', 'doctorx-hardening' ) : __( 'Counting where visitors come from is off. The counts so far are kept until you delete them.', 'doctorx-hardening' ) );
	}

	/** The download button. */
	public static function do_download() {
		self::guard( 'download' );
		$was = self::counting();
		$got = self::download();
		self::caches_follow( $was );
		self::back( is_wp_error( $got ) ? $got->get_error_message() : __( 'The city database was downloaded and is in use.', 'doctorx-hardening' ), is_wp_error( $got ) ? 'warning' : 'success' );
	}

	/** The delete button. */
	public static function do_delete() {
		self::guard( 'delete' );
		$was = self::counting();
		self::delete_all();
		self::caches_follow( $was );
		self::back( __( 'The city database and every count were deleted. Counting is off.', 'doctorx-hardening' ) );
	}

	/** Settings → Hardening → Where visitors come from. */
	public static function render() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$s   = self::settings();
		$msg = DoctorX_Hardening_Hold::take_for( get_current_user_id(), 'places_msg' );
		if ( is_array( $msg ) ) {
			echo '<div class="notice notice-' . esc_attr( in_array( $msg['state'], array( 'success', 'warning', 'error', 'info' ), true ) ? $msg['state'] : 'info' ) . '" id="drx-places-msg" role="status"><p>' . esc_html( $msg['msg'] ) . '</p></div>';
		}
		$path = self::path();
		echo '<div id="drx-places" class="drx-places-card">';
		echo '<h2>' . esc_html__( 'Where visitors come from', 'doctorx-hardening' ) . '</h2>';
		echo '<p class="description">' . esc_html__( 'The top cities and countries of your visitors over the last 7 and 30 days, placed by each visitor\'s address in a free city database kept on your server.', 'doctorx-hardening' ) . '</p>';
		echo '<p id="drx-places-privacy"><strong>' . esc_html__( 'What is kept:', 'doctorx-hardening' ) . '</strong> ' . esc_html__( 'only the city and the country, counted per day, for 31 days. No address, no visitor record and nothing that names a person is kept. To count each visitor once a day, the browser keeps a small cookie that holds only the date. Search engines and other known crawlers, and the site\'s own requests, are not counted.', 'doctorx-hardening' ) . '</p>';

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="drx-places-form">';
		echo '<input type="hidden" name="action" value="drxh_places_save">';
		wp_nonce_field( 'drxh_places_save' );
		echo '<p><label for="drx-places-on"><input type="checkbox" id="drx-places-on" name="drxh_places_on" value="1"' . checked( ! empty( $s['on'] ), true, false ) . '> ' . esc_html__( 'Count where visitors come from', 'doctorx-hardening' ) . '</label></p>';
		submit_button( __( 'Save', 'doctorx-hardening' ), 'primary', 'submit', false );
		echo '</form>';

		echo '<h3>' . esc_html__( 'The city database', 'doctorx-hardening' ) . '</h3>';
		if ( '' !== $path ) {
			/* translators: 1: date and time of the download, 2: size of the file, such as 121 MB */
			echo '<p id="drx-places-file">' . esc_html( sprintf( __( 'Downloaded %1$s (%2$s). It is updated only when you press the button again. DB-IP publishes a new one each month.', 'doctorx-hardening' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $s['at'] ), size_format( (int) $s['size'], 1 ) ) ) . '</p>';
		} else {
			echo '<p id="drx-places-file">' . esc_html__( 'Not downloaded yet. Nothing is counted until it is. The button downloads DB-IP\'s free "IP to City Lite" file (about 120 MB) from download.db-ip.com into your uploads folder, in a folder closed to the web. DB-IP gives it under the CC BY 4.0 licence, which asks for the credit line below.', 'doctorx-hardening' ) . '</p>';
		}
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="drx-places-dl">';
		echo '<input type="hidden" name="action" value="drxh_places_download">';
		wp_nonce_field( 'drxh_places_download' );
		submit_button( '' !== $path ? __( 'Update the city database', 'doctorx-hardening' ) : __( 'Download the city database', 'doctorx-hardening' ), 'secondary', 'submit', false );
		echo '</form>';

		$t7  = self::totals( 7 );
		$t30 = self::totals( 30 );
		echo '<div class="drx-places-grid">';
		foreach ( array( 'p' => __( 'Top cities', 'doctorx-hardening' ), 'c' => __( 'Top countries', 'doctorx-hardening' ) ) as $kind => $title ) {
			echo '<div class="drx-places-col">';
			echo '<h3>' . esc_html( $title ) . '</h3>';
			$top = self::top( $t30, $kind, 10 );
			if ( ! $top ) {
				echo '<p class="drx-places-none">' . esc_html__( 'No visitors counted yet.', 'doctorx-hardening' ) . '</p></div>';
				continue;
			}
			echo '<table class="widefat striped drx-places-table" id="drx-places-' . esc_attr( 'p' === $kind ? 'cities' : 'countries' ) . '"><thead><tr><th scope="col">' . esc_html( 'p' === $kind ? __( 'City', 'doctorx-hardening' ) : __( 'Country', 'doctorx-hardening' ) ) . '</th><th scope="col" class="num">' . esc_html__( 'Last 7 days', 'doctorx-hardening' ) . '</th><th scope="col" class="num">' . esc_html__( 'Last 30 days', 'doctorx-hardening' ) . '</th></tr></thead><tbody>';
			foreach ( $top as $row ) {
				$n7 = isset( $t7[ $kind ][ $row['key'] ] ) ? (int) $t7[ $kind ][ $row['key'] ] : 0;
				echo '<tr><td>' . esc_html( $row['label'] ) . '</td><td class="num">' . esc_html( number_format_i18n( $n7 ) ) . '</td><td class="num">' . esc_html( number_format_i18n( $row['n'] ) ) . '</td></tr>';
			}
			echo '</tbody></table></div>';
		}
		echo '</div>';
		/* translators: 1: visitors in the last 7 days, 2: visitors in the last 30 days */
		echo '<p id="drx-places-total">' . esc_html( sprintf( __( 'Visitors counted: %1$s in the last 7 days, %2$s in the last 30 days.', 'doctorx-hardening' ), number_format_i18n( $t7['n'] ), number_format_i18n( $t30['n'] ) ) ) . '</p>';
		echo '<p class="description">' . esc_html__( 'Each page asks your site once a day to count the visitor, so pages served from a page cache are counted too. A visitor whose browser runs no scripts is not counted, and one whose browser refuses cookies is counted at each page.', 'doctorx-hardening' ) . '</p>';

		echo '<p id="drx-places-credit">' . wp_kses( sprintf( /* translators: %s: link to DB-IP */ __( 'IP Geolocation by %s (IP to City Lite, licensed under CC BY 4.0).', 'doctorx-hardening' ), '<a href="https://db-ip.com" rel="noopener">DB-IP</a>' ), array( 'a' => array( 'href' => array(), 'rel' => array() ) ) ) . '</p>';

		if ( '' !== $path || get_option( self::DAYS ) ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="drx-places-del">';
			echo '<input type="hidden" name="action" value="drxh_places_delete">';
			wp_nonce_field( 'drxh_places_delete' );
			submit_button( __( 'Delete the city database and the counts', 'doctorx-hardening' ), 'delete', 'submit', false );
			echo '</form>';
		}
		echo '</div>';
	}
}
