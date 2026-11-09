<?php
/**
 * Background requests of a signed-in person come from this site.
 *
 * A page of another website can make a signed-in person's browser send a request to this site's admin-ajax.php or
 * REST API, with that person's cookie. The browser says where such a request comes from in its Origin header (or,
 * when there is no Origin, its Referer). A request that names another website is refused. A request that names no
 * place at all goes on as before (some browsers, privacy add-ons and every server-side tool send neither), so
 * nothing that works now stops.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Same_Site {

	public static function init() {
		add_action( 'admin_init', array( __CLASS__, 'ajax' ), -1000 );
		// After WordPress's own cookie check (100): only then is it known that the cookie signed the person in.
		add_filter( 'rest_authentication_errors', array( __CLASS__, 'rest' ), 101 );
	}

	/**
	 * Whether the request's Origin (or, without one, its Referer) names another website.
	 *
	 * @return bool False when it names this site or names no place.
	 */
	public static function foreign() {
		$origin  = isset( $_SERVER['HTTP_ORIGIN'] ) && is_string( $_SERVER['HTTP_ORIGIN'] ) ? trim( sanitize_text_field( wp_unslash( $_SERVER['HTTP_ORIGIN'] ) ) ) : '';
		$referer = isset( $_SERVER['HTTP_REFERER'] ) && is_string( $_SERVER['HTTP_REFERER'] ) ? trim( sanitize_text_field( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) ) : '';
		$from    = '' !== $origin ? $origin : $referer;
		if ( '' === $from ) {
			return false;
		}
		// The browser's own word, sent by every browser of the last years on https: the request comes from this
		// very site. It is right also where a page asks for no Referer (Referrer-Policy: no-referrer), where a form
		// or a beacon then says "Origin: null".
		if ( 'same-origin' === self::fetch_meta( 'HTTP_SEC_FETCH_SITE' ) ) {
			return (bool) apply_filters( 'doctorx_hardening_foreign_origin', false, $from );
		}
		// A link followed from another website is a page being opened, not a background request: an address in an
		// email, or Google or Facebook sending a person back after "Continue with Google" (DoctorX Commerce's
		// sign-in comes back to admin-ajax.php). A GET the browser calls "navigate", or a GET with no Origin from a
		// browser that does not say, goes on as before.
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';
		$mode   = self::fetch_meta( 'HTTP_SEC_FETCH_MODE' );
		if ( in_array( $method, array( 'GET', 'HEAD' ), true ) && ( 'navigate' === $mode || ( '' === $mode && '' === $origin ) ) ) {
			return (bool) apply_filters( 'doctorx_hardening_foreign_origin', false, $from );
		}
		// "null" is what a browser sends from a sandboxed frame or a local file: not this site.
		$host = self::host( $from );
		$ours = '' !== $host && in_array( $host, self::hosts(), true );
		if ( ! $ours && '' !== $host && isset( $_SERVER['HTTP_HOST'] ) && is_string( $_SERVER['HTTP_HOST'] ) ) {
			// The address the browser sent this very request to: the site opened at a second address of its own
			// (the host's temporary address, the server's IP, a second domain that does not redirect). A browser
			// sends a request to this server only under a name of this server, so another website cannot be it.
			$ours = self::host( '//' . sanitize_text_field( wp_unslash( $_SERVER['HTTP_HOST'] ) ) ) === $host;
		}
		if ( ! $ours && '' !== $host && is_multisite() ) {
			$bare = 0 === strpos( $host, 'www.' ) ? substr( $host, 4 ) : $host;
			$name = preg_replace( '/:\d+$/', '', $bare );
			$ours = (bool) get_sites( array( 'domain__in' => array( $name, 'www.' . $name ), 'number' => 1, 'fields' => 'ids' ) );
		}
		/**
		 * Whether a background request of a signed-in person from this place is refused.
		 *
		 * @param bool   $refuse True when the place is not this site.
		 * @param string $from   The Origin or Referer the browser sent.
		 */
		return (bool) apply_filters( 'doctorx_hardening_foreign_origin', ! $ours, $from );
	}

	/**
	 * This site's own places: its address, its WordPress address, its admin address and (on a network) the network's.
	 *
	 * @return string[] Hosts in small letters, with a port only when it is not 80 or 443, without "www.".
	 */
	public static function hosts() {
		$urls = array( home_url( '/' ), site_url( '/' ), admin_url( '/' ) );
		if ( is_multisite() ) {
			$urls[] = network_home_url( '/' );
			$urls[] = network_site_url( '/' );
		}
		$out = array();
		foreach ( $urls as $u ) {
			$h = self::host( $u );
			if ( '' !== $h ) {
				$out[] = $h;
			}
		}
		/**
		 * More hosts whose pages may send background requests for a signed-in person (a front end on another domain).
		 *
		 * @param string[] $hosts Hosts as "example.com" or "example.com:8080".
		 */
		$more = (array) apply_filters( 'doctorx_hardening_same_site_hosts', array() );
		foreach ( $more as $h ) {
			$h = self::host( false === strpos( (string) $h, '//' ) ? '//' . $h : (string) $h );
			if ( '' !== $h ) {
				$out[] = $h;
			}
		}
		return array_values( array_unique( $out ) );
	}

	/**
	 * The place of an address as it is compared.
	 *
	 * @param string $url Address or origin.
	 * @return string '' when it names no host.
	 */
	public static function host( $url ) {
		$p = wp_parse_url( (string) $url );
		if ( ! is_array( $p ) || empty( $p['host'] ) ) {
			return '';
		}
		$host = strtolower( trim( (string) $p['host'], '[]' ) );
		$host = 0 === strpos( $host, 'www.' ) ? substr( $host, 4 ) : $host;
		$port = isset( $p['port'] ) ? (int) $p['port'] : 0;
		return $host . ( $port > 0 && 80 !== $port && 443 !== $port ? ':' . $port : '' );
	}

	/**
	 * One of the browser's Sec-Fetch- headers, in small letters.
	 *
	 * @param string $key Its name in $_SERVER.
	 * @return string '' when not sent.
	 */
	private static function fetch_meta( $key ) {
		return isset( $_SERVER[ $key ] ) && is_string( $_SERVER[ $key ] ) ? strtolower( trim( sanitize_text_field( wp_unslash( $_SERVER[ $key ] ) ) ) ) : '';
	}

	/** Whether this request is one the check looks at (a preflight carries no cookie and changes nothing). */
	private static function looked_at() {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';
		/**
		 * Whether background requests of a signed-in person from another website are refused. On by default.
		 *
		 * @param bool $on True.
		 */
		return 'OPTIONS' !== $method && (bool) apply_filters( 'doctorx_hardening_same_site_check', true );
	}

	/** The words of a refusal. */
	private static function words() {
		return __( 'This request came from another website, so it was refused. Reload the page on this site and try again.', 'doctorx-hardening' );
	}

	/** admin-ajax.php, for a signed-in person: a request from another website is refused. */
	public static function ajax() {
		if ( ! wp_doing_ajax() || ! is_user_logged_in() || ! self::looked_at() || ! self::foreign() ) {
			return;
		}
		wp_die( esc_html( self::words() ), '', array( 'response' => 403 ) );
	}

	/**
	 * The REST API, for a person signed in by the cookie: a request from another website is refused.
	 *
	 * @param WP_Error|null|true $result What the checks before said.
	 * @return WP_Error|null|true
	 */
	public static function rest( $result ) {
		// True only when WordPress's cookie check signed the person in. Without a cookie WordPress sets it to a word
		// ("malformed"), and an application password then signs the person in: that is not the browser's cookie.
		if ( is_wp_error( $result ) || ! isset( $GLOBALS['wp_rest_auth_cookie'] ) || true !== $GLOBALS['wp_rest_auth_cookie'] || ! is_user_logged_in() || ! self::looked_at() || ! self::foreign() ) {
			return $result;
		}
		return new WP_Error( 'drxh_foreign_origin', self::words(), array( 'status' => 403 ) );
	}
}
