<?php
/**
 * The hidden sign-in door (off until switched on).
 *
 * The sign-in page answers at an address of the owner's choosing (example.com/my-door/). Somebody who is not
 * signed in and asks for wp-login.php or /wp-admin/ gets "not found", so the scanners that try passwords on
 * every WordPress site in the world do not find the door. What keeps working, on purpose:
 *   - links that set a new password (emailed links to wp-login.php?action=rp|resetpass with their key), and
 *     the confirmation links of privacy requests (action=confirmaction with its key);
 *   - the password form of a protected post (action=postpass), signing out (action=logout with its nonce);
 *   - everybody who is signed in (wp-login.php answers them as before);
 *   - admin-ajax.php, admin-post.php, the REST API, XML-RPC (it has its own switch), WP-Cron and WP-CLI, which
 *     never pass through the sign-in page.
 * Every address WordPress makes for the sign-in page (site_url, wp_login_url, logout and lost-password links,
 * redirects) carries the new address, but only for somebody who may know it: a person signed in, a request through
 * the door itself, a person who has just used an emailed reset key, WP-CLI and scheduled jobs. A stranger is never
 * told it (review 2): a "Log in" link, "log in to reply", wp-signup.php, a plugin sending a stranger to the sign-in
 * page all keep wp-login.php, which answers that stranger "not found". A browser that once came through the door
 * keeps a small signed cookie, and WordPress's redirects to the sign-in page (never the page's text, which a page
 * cache could keep) take it to the door.
 *
 * Ways back: define( 'DOCTORX_HARDENING_NO_DOOR', true ); in wp-config.php, or `wp doctorx-hardening door off`.
 * The administration address is told the new address by email whenever it is set or changed.
 *
 * Not offered on a multisite network in this version.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Door {

	/** Addresses the door may not take (they belong to WordPress or are the first thing a scanner tries). */
	const RESERVED = array( 'wp-admin', 'wp-login', 'wp-login.php', 'login', 'admin', 'dashboard', 'wp-json', 'wp-content', 'wp-includes', 'feed', 'comments', 'xmlrpc', 'xmlrpc.php', 'signin', 'sign-in', 'user', 'wp', 'drxh2fa', 'robots.txt', 'sitemap', 'wp-sitemap.xml', 'well-known', 'office', 'search', 'page', 'author', 'category', 'tag', 'embed', 'trackback' );

	/** @var bool True while this request is the door's own (wp-login.php is being shown at the new address). */
	private static $through_door = false;

	/**
	 * @var bool True while wp-login.php itself is let through (an emailed reset link of before the door, somebody
	 * signed in): the whole request then stays on wp-login.php, because WordPress keeps the reset key in a cookie
	 * that only that path receives.
	 */
	private static $old_door = false;

	/** @var bool True once this request belongs to somebody who may know the door (signed out, a reset key used). */
	private static $told = false;

	/** The cookie a browser that came through the door keeps (signed; says nothing to anybody else). */
	const SEEN = 'wp-drxh-seen';

	/**
	 * Is the door working now? Not with the wp-config line, not on a network, and not without an address.
	 *
	 * @return bool
	 */
	public static function active() {
		if ( ! DoctorX_Hardening_Guard::on( 'door' ) || is_multisite() || ( defined( 'DOCTORX_HARDENING_NO_DOOR' ) && DOCTORX_HARDENING_NO_DOOR ) ) {
			return false;
		}
		return '' !== self::slug();
	}

	/** @return string The door's address part, or '' when none is set or it is not usable. */
	public static function slug() {
		$slug = (string) DoctorX_Hardening_Guard::settings()['door_slug'];
		return '' === self::slug_problem( $slug, false ) ? $slug : '';
	}

	/**
	 * Why an address part cannot be the door ('' when it can).
	 *
	 * @param string $slug        The part.
	 * @param bool   $check_pages Also refuse a part a page, post or category of the site already answers.
	 * @return string
	 */
	public static function slug_problem( $slug, $check_pages = true ) {
		$slug = (string) $slug;
		if ( ! preg_match( '/^[a-z0-9](?:[a-z0-9-]{2,48})[a-z0-9]$/', $slug ) ) {
			return __( 'Use 4 to 50 small letters, digits and dashes, starting and ending with a letter or digit (for example my-door-27).', 'doctorx-hardening' );
		}
		if ( in_array( $slug, self::RESERVED, true ) || 0 === strpos( $slug, 'wp-' ) ) {
			return __( 'That address belongs to WordPress itself, or is the first one a scanner tries. Choose another.', 'doctorx-hardening' );
		}
		if ( $check_pages && ( get_page_by_path( $slug, OBJECT, get_post_types( array( 'public' => true ) ) ) || term_exists( $slug ) ) ) {
			return __( 'A page or another entry of this site already answers at that address. Choose another.', 'doctorx-hardening' );
		}
		return '';
	}

	/** The full address of the door. */
	public static function url( $scheme = null ) {
		return home_url( '/' . self::slug() . '/', $scheme );
	}

	public static function init() {
		if ( ! self::active() ) {
			return;
		}
		add_action( 'plugins_loaded', array( __CLASS__, 'route' ), 1 );
		add_action( 'init', array( __CLASS__, 'shut_admin' ), 1 );
		add_action( 'wp_login', array( __CLASS__, 'remember' ) );
		add_action( 'wp_logout', array( __CLASS__, 'signed_out' ) );
		add_action( 'after_password_reset', array( __CLASS__, 'remember' ) );
		add_action( 'login_form_entered_recovery_mode', array( __CLASS__, 'tell_this_request' ) );
		// WordPress sends /login and /wp-login (when nothing else answers there) to the sign-in page: for a stranger
		// that redirect would name the door. Only somebody signed in is still sent on.
		remove_action( 'template_redirect', 'wp_redirect_admin_locations', 1000 );
		add_action( 'template_redirect', array( __CLASS__, 'admin_locations' ), 1000 );
		add_filter( 'site_url', array( __CLASS__, 'rewrite_url' ), 99, 3 );
		add_filter( 'network_site_url', array( __CLASS__, 'rewrite_url' ), 99, 3 );
		add_filter( 'wp_redirect', array( __CLASS__, 'rewrite_redirect' ), 99 );
		add_filter( 'login_url', array( __CLASS__, 'rewrite_plain' ), 99 );
		add_filter( 'logout_url', array( __CLASS__, 'rewrite_plain' ), 99 );
		add_filter( 'lostpassword_url', array( __CLASS__, 'rewrite_plain' ), 99 );
		add_filter( 'register_url', array( __CLASS__, 'rewrite_plain' ), 99 );
		add_filter( 'recovery_mode_begin_url', array( __CLASS__, 'recovery_url' ), 99 );
		// So that a page-cache plugin never keeps the door, nor a "not found" made for a stranger.
		add_filter( 'doctorx_hardening_door_url', array( __CLASS__, 'url' ) );
	}

	/** @return string The path of this request below the site's own folder, without slashes at either end. */
	private static function request_path() {
		$uri  = isset( $_SERVER['REQUEST_URI'] ) ? wp_sanitize_redirect( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : ''; // Address characters only (percent-encoding kept), compared with the door's address.
		$path = rawurldecode( (string) wp_parse_url( $uri, PHP_URL_PATH ) );
		$base = trim( (string) wp_parse_url( home_url( '/' ), PHP_URL_PATH ), '/' );
		$path = trim( $path, '/' );
		if ( '' !== $base ) {
			if ( 0 !== strpos( $path . '/', $base . '/' ) ) {
				return '';
			}
			$path = trim( (string) substr( $path, strlen( $base ) ), '/' );
		}
		return $path;
	}

	/**
	 * Early in every request: the door's address shows the sign-in page; wp-login.php for a stranger answers
	 * "not found", except for the links that must keep working.
	 */
	public static function route() {
		global $pagenow;
		$path = self::request_path();
		if ( self::slug() === $path ) {
			self::$through_door = true;
			$pagenow            = 'wp-login.php'; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- the page being shown.
			add_action( 'wp_loaded', array( __CLASS__, 'show_login' ), 1 );
			return;
		}
		if ( 'wp-login.php' === $pagenow || 'wp-login.php' === basename( $path ) ) {
			if ( self::may_use_old_door() ) {
				self::$old_door = true;
			} else {
				add_action( 'wp_loaded', array( __CLASS__, 'not_found' ), 1 );
			}
			return;
		}
		// /wp-admin/ is shut this early too: the Customizer (customize.php) sends a stranger to the sign-in page
		// already on setup_theme, before init (review 2).
		self::shut_admin();
	}

	/**
	 * May this request use wp-login.php itself? The links that must keep working, and everybody signed in.
	 *
	 * @return bool
	 */
	public static function may_use_old_door() {
		// Deciding whether a visitor who is not signed in may reach wp-login.php (no form of ours, so no nonce): values are
		// only compared or tested for presence, nothing is saved, and each WordPress action checks its own key or nonce next.
		// phpcs:disable WordPress.Security.NonceVerification
		// The action exactly as wp-login.php will read it: a look-alike ("Postpass", "RP", "logout\0") is no action
		// wp-login.php knows, so it would show the sign-in form, and must not be let through (review 1, 21 Oct).
		// Only one of these fixed names is ever kept: the request's own value is compared with them exactly, never cleaned first.
		$known  = array( 'rp', 'resetpass', 'confirmaction', 'enter_recovery_mode', 'postpass', 'logout' );
		$found  = isset( $_REQUEST['action'] ) && is_string( $_REQUEST['action'] ) ? array_search( $_REQUEST['action'], $known, true ) : false;
		$action = false === $found ? '' : $known[ $found ];
		if ( in_array( $action, array( 'rp', 'resetpass' ), true ) && ( isset( $_GET['key'] ) || isset( $_COOKIE[ 'wp-resetpass-' . COOKIEHASH ] ) ) ) {
			return true;
		}
		if ( 'confirmaction' === $action && isset( $_GET['request_id'], $_GET['confirm_key'] ) ) {
			return true;
		}
		// The recovery-mode link WordPress emails after a fatal error (its key is checked by WordPress), and the
		// sign-in that follows it while its signed cookie is there: a way back that must not be "not found".
		if ( 'enter_recovery_mode' === $action && isset( $_GET['rm_token'], $_GET['rm_key'] ) ) {
			return true;
		}
		if ( defined( 'RECOVERY_MODE_COOKIE' ) && isset( $_COOKIE[ RECOVERY_MODE_COOKIE ] ) && class_exists( 'WP_Recovery_Mode_Cookie_Service' ) ) {
			$valid = ( new WP_Recovery_Mode_Cookie_Service() )->validate_cookie();
			if ( true === $valid ) {
				return true;
			}
		}
		if ( 'postpass' === $action || ( 'logout' === $action && isset( $_REQUEST['_wpnonce'] ) ) ) {
			return true;
		}
		// phpcs:enable
		if ( function_exists( 'wp_validate_auth_cookie' ) && wp_validate_auth_cookie( '', 'logged_in' ) ) {
			return true;
		}
		/**
		 * Whether this request may still use wp-login.php while the hidden door is on (true lets it through).
		 *
		 * @param bool $allow Allowed so far.
		 */
		return (bool) apply_filters( 'doctorx_hardening_door_allow', false );
	}

	/** Show WordPress's own sign-in page at the door's address. */
	public static function show_login() {
		global $error, $interim_login, $action, $user_login, $user, $redirect_to; // phpcs:ignore -- the variables wp-login.php itself reads.
		self::remember();
		nocache_headers();
		header( 'Cache-Control: no-store, private' );
		require ABSPATH . 'wp-login.php';
		exit;
	}

	/** A plain "not found": the same answer for wp-login.php and /wp-admin/ whatever is behind them. */
	public static function not_found() {
		status_header( 404 );
		nocache_headers();
		header( 'Content-Type: text/html; charset=' . get_option( 'blog_charset' ) );
		/**
		 * The page a stranger gets for wp-login.php and /wp-admin/ while the hidden door is on.
		 *
		 * @param string $html Default: a short "Not found" page.
		 */
		// /wp-admin/ is shut before the theme is set up (see route()): translations may not be loaded that early, so the
		// page then says it in plain English.
		$words = did_action( 'after_setup_theme' ) ? esc_html__( 'Not found', 'doctorx-hardening' ) : 'Not found';
		echo apply_filters( 'doctorx_hardening_door_not_found', '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>' . $words . '</title></head><body><h1>' . $words . '</h1></body></html>' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built escaped above; a filter's own page.
		exit;
	}

	/**
	 * /wp-admin/ for somebody who is not signed in: "not found" instead of a redirect that would name the door.
	 * admin-ajax.php and admin-post.php keep working for visitors (forms and buttons of the site use them).
	 */
	public static function shut_admin() {
		global $pagenow;
		if ( ! is_admin() || wp_doing_ajax() || wp_doing_cron() || 'admin-post.php' === $pagenow || self::signed_in() || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}
		self::not_found();
	}

	/** Does this request carry a valid sign-in? (Read from the cookie: it also works before init.) */
	private static function signed_in() {
		return function_exists( 'wp_validate_auth_cookie' ) && (bool) wp_validate_auth_cookie( '', 'logged_in' );
	}

	/**
	 * May this request be told the door's address? Somebody signed in, a request through the door, somebody who
	 * just signed out or used an emailed key, WP-CLI and scheduled jobs (what they make goes to account holders).
	 *
	 * @return bool
	 */
	public static function may_know() {
		return self::$through_door || self::$told || ( defined( 'WP_CLI' ) && WP_CLI ) || wp_doing_cron() || self::signed_in();
	}

	/** The signed value of the "came through the door" cookie (changes with the door's address and the site's keys). */
	private static function seen_value() {
		return substr( hash_hmac( 'sha256', 'door|' . self::slug(), wp_salt( 'logged_in' ) ), 0, 32 );
	}

	/** Did this browser come through the door before? */
	private static function seen() {
		$given = isset( $_COOKIE[ self::SEEN ] ) && is_string( $_COOKIE[ self::SEEN ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ self::SEEN ] ) ) : '';
		return '' !== $given && hash_equals( self::seen_value(), $given );
	}

	/** This request may know the door, and the browser keeps the signed cookie (a year). */
	public static function remember() {
		self::$told = true;
		if ( headers_sent() || ( defined( 'WP_CLI' ) && WP_CLI ) || self::seen() ) {
			return;
		}
		setcookie(
			self::SEEN,
			self::seen_value(),
			array(
				'expires'  => time() + YEAR_IN_SECONDS,
				'path'     => COOKIEPATH ? COOKIEPATH : '/',
				'domain'   => COOKIE_DOMAIN ? COOKIE_DOMAIN : '',
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);
	}

	/**
	 * Somebody who was signed in signed out: the "signed out" page may be the door. A stranger following the "do you
	 * really want to log out?" link (whose nonce is valid for nobody) was never signed in and is told nothing.
	 *
	 * @param int $user_id Who signed out (0: nobody was signed in).
	 */
	public static function signed_out( $user_id = 0 ) {
		if ( (int) $user_id > 0 ) {
			self::$told = true;
		}
	}

	/** This request may know the door (a recovery-mode key was used). */
	public static function tell_this_request() {
		self::$told = true;
	}

	/** WordPress's own /login, /admin shortcuts, for signed-in people only (a stranger gets the page's "not found"). */
	public static function admin_locations() {
		if ( ( is_user_logged_in() || self::seen() ) && function_exists( 'wp_redirect_admin_locations' ) ) {
			wp_redirect_admin_locations();
		}
	}

	/**
	 * Any address of wp-login.php WordPress makes carries the door instead. Not the password form of a protected
	 * post (action=postpass): it keeps working at wp-login.php, and every visitor of such a post would read the door.
	 *
	 * @param string $url    The address.
	 * @param string $path   The path asked for.
	 * @param string $scheme The scheme.
	 * @return string
	 */
	public static function rewrite_url( $url, $path = '', $scheme = null ) {
		return self::rewrite_plain( $url );
	}

	public static function rewrite_plain( $url ) {
		return self::may_know() ? self::to_door( $url ) : $url;
	}

	/**
	 * A redirect to the sign-in page: to the door for somebody who may know it, and for a browser that came through
	 * the door before (then never kept by a cache). A stranger is sent to wp-login.php, which says "not found".
	 *
	 * @param string $location Where to.
	 * @return string
	 */
	public static function rewrite_redirect( $location ) {
		if ( self::may_know() ) {
			return self::to_door( $location );
		}
		if ( self::seen() ) {
			$door = self::to_door( $location );
			if ( $door !== $location && ! headers_sent() ) {
				nocache_headers();
				header( 'Cache-Control: no-store, private' );
			}
			return $door;
		}
		return $location;
	}

	/** An address of wp-login.php as the same address at the door. */
	private static function to_door( $url ) {
		if ( ( self::$old_door && ! self::$told ) || ! is_string( $url ) || false === strpos( $url, 'wp-login.php' ) || ! self::active() ) {
			return $url;
		}
		$parts = explode( '?', $url, 2 );
		if ( 'wp-login.php' !== basename( (string) wp_parse_url( $parts[0], PHP_URL_PATH ) ) ) {
			return $url;
		}
		if ( isset( $parts[1] ) ) {
			parse_str( $parts[1], $q );
			if ( isset( $q['action'] ) && 'postpass' === $q['action'] ) {
				return $url;
			}
		}
		$door = self::url( (string) wp_parse_url( $parts[0], PHP_URL_SCHEME ) ?: null );
		return isset( $parts[1] ) ? $door . '?' . $parts[1] : $door;
	}

	/**
	 * The link WordPress emails after a fatal error must stay on wp-login.php: WordPress reads it there only, before
	 * any plugin is loaded (review 2: with the door it opened the plain sign-in page and recovery mode never began).
	 * wp-login.php lets that link and the sign-in that follows through (see may_use_old_door()).
	 *
	 * @param string $url The link.
	 * @return string
	 */
	public static function recovery_url( $url ) {
		if ( ! is_string( $url ) || '' === self::slug() ) {
			return $url;
		}
		$parts = explode( '?', $url, 2 );
		$tail  = '/' . self::slug() . '/';
		if ( substr( $parts[0], -strlen( $tail ) ) !== $tail ) {
			return $url;
		}
		$old = set_url_scheme( trailingslashit( (string) get_option( 'siteurl' ) ) . 'wp-login.php', 'login' );
		return isset( $parts[1] ) ? $old . '?' . $parts[1] : $old;
	}

	/** Is this request the door's own? */
	public static function through_door() {
		return self::$through_door;
	}

	/**
	 * Tell the administration address the door's new address (when it is set or changed).
	 *
	 * @param string $slug The new part.
	 * @return bool Whether the mail system took the message.
	 */
	public static function tell_owner( $slug ) {
		$site = wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES );
		$url  = home_url( '/' . $slug . '/' );
		/* translators: 1: the new sign-in address, 2: wp-config line, 3: WP-CLI command */
		$text = sprintf( __( "The sign-in page of this site now answers at:\n\n%1\$s\n\nKeep this address. Strangers who ask for wp-login.php or /wp-admin/ get \"not found\". Links that set a new password keep working.\n\nIf the address is ever lost, either of these switches the hidden door off again:\n- the line %2\$s in wp-config.php (above \"That's all, stop editing\"), or\n- the command %3\$s on the server.", 'doctorx-hardening' ), $url, "define( 'DOCTORX_HARDENING_NO_DOOR', true );", 'wp doctorx-hardening door off' );
		return (bool) wp_mail( (string) get_option( 'admin_email' ), '[' . $site . '] ' . __( 'Your new sign-in address', 'doctorx-hardening' ), $text . "\n\n" . home_url( '/' ) . "\n" );
	}
}
