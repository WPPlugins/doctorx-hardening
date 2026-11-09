<?php
/**
 * Probe ban (off until switched on): an address that asks for three different scanner-only addresses within an
 * hour (.env, .git/, wp-config.php copies, phpMyAdmin, backup files, shell scripts...) gets "forbidden" from the
 * whole site for seven days. Numbers can be changed.
 *
 * Never banned: addresses on the sign-in guard's trusted list, the server itself and private networks, and any
 * request that says it is Googlebot, Bingbot or another search or AI crawler (a crawler is never risked; a
 * scanner that pretends to be one is simply not banned). Only addresses that are not found are counted, so a
 * page of the site that happens to share a word is never one of them.
 *
 * The ban list is kept small (500 addresses at most, newest kept) and loaded with the site's other settings
 * while this is on. The same list can be sent to Cloudflare on a click (Hardening → Sign-in and server), and is
 * given as nginx lines.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Probe_Ban {

	const BANS = 'doctorx_hardening_bans';
	const HITS = 'doctorx_hardening_probe_hits';
	const MAX  = 500;

	/** Paths only a scanner asks for (lower case; a path matches when it contains one). */
	public static function patterns() {
		/**
		 * The scanner-only addresses that count toward a probe ban.
		 *
		 * @param string[] $patterns Lower-case pieces of a path.
		 */
		return (array) apply_filters(
			'doctorx_hardening_probe_patterns',
			array( '/.env', '/.git/', '/.svn/', '/.aws/', '/.ssh/', '/.htpasswd', 'wp-config.php.', 'wp-config.bak', 'wp-config.old', 'wp-config.txt', '/phpmyadmin', '/pma/', '/myadmin', '/vendor/phpunit', '/cgi-bin/', 'alfacgiapi', '/alfa_data', 'eval-stdin.php', '/shell.php', '/wso.php', '/c99.php', '/r57.php', '.sql', '.bak', '/backup.zip', '/backup.tar', '/.ds_store', '/server-status', '/actuator/', '/boaform/', '/setup.cgi' )
		);
	}

	/** Agents never counted (search and AI crawlers, and monitoring the owner may run). */
	public static function crawler_words() {
		// Wide on purpose: a scanner that calls itself one of these is simply not banned; a real crawler is never risked.
		// "google" also covers GoogleOther, Storebot-Google, FeedFetcher-Google, APIs-Google, Google-Site-Verification.
		return array( 'googlebot', 'google', 'bingbot', 'bingpreview', 'msnbot', 'applebot', 'duckduckbot', 'duckassistbot', 'yandex', 'baiduspider', 'petalbot', 'oai-searchbot', 'chatgpt-user', 'gptbot', 'perplexity', 'claudebot', 'claude-searchbot', 'claude-user', 'anthropic', 'meta-externalagent', 'meta-externalfetcher', 'facebookexternalhit', 'amazonbot', 'ccbot', 'bytespider', 'mistralai', 'cohere', 'youbot', 'adsbot', 'mediapartners', 'linkedinbot', 'twitterbot', 'slurp' );
	}

	public static function init() {
		add_action( 'plugins_loaded', array( __CLASS__, 'refuse_banned' ), 2 );
		add_action( 'template_redirect', array( __CLASS__, 'count_404' ), 99 );
	}

	/** @return array ip => array( until, why ). */
	public static function bans() {
		$all  = wp_load_alloptions();
		$bans = isset( $all[ self::BANS ] ) ? get_option( self::BANS, array() ) : array();
		return is_array( $bans ) ? $bans : array();
	}

	/** Early in each request: a banned address gets 403 and nothing else. */
	public static function refuse_banned() {
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || wp_doing_cron() || self::off_by_constant() ) {
			return;
		}
		$ip   = DoctorX_Hardening_Guard::ip();
		$key  = DoctorX_Hardening_Guard::key( $ip );
		$bans = self::bans();
		if ( '' === $ip || ! isset( $bans[ $key ] ) || (int) $bans[ $key ]['until'] <= time() || DoctorX_Hardening_Guard::never_paused( $ip ) || DoctorX_Hardening_Guard::is_known( $ip ) || self::signed_in_admin() ) {
			return;
		}
		status_header( 403 );
		nocache_headers();
		header( 'Content-Type: text/plain; charset=utf-8' );
		echo "Forbidden\n";
		exit;
	}

	/** The wp-config way out (review 2): define( 'DOCTORX_HARDENING_NO_PROBE_BAN', true ); nobody banned or counted. */
	public static function off_by_constant() {
		return defined( 'DOCTORX_HARDENING_NO_PROBE_BAN' ) && DOCTORX_HARDENING_NO_PROBE_BAN;
	}

	/** Does this request carry a valid sign-in of an administrator (who is never shut out by a ban)? */
	private static function signed_in_admin() {
		$id = function_exists( 'wp_validate_auth_cookie' ) ? (int) wp_validate_auth_cookie( '', 'logged_in' ) : 0;
		return $id > 0 && user_can( $id, 'manage_options' );
	}

	/** Is this request's agent a crawler that is never counted? */
	public static function is_crawler() {
		$agent = isset( $_SERVER['HTTP_USER_AGENT'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) ) : '';
		foreach ( self::crawler_words() as $w ) {
			if ( false !== strpos( $agent, $w ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Is a path a scanner-only address?
	 *
	 * @param string $path Path of the request.
	 * @return string The pattern it matched, or ''.
	 */
	public static function probe_of( $path ) {
		$path = strtolower( (string) $path );
		foreach ( self::patterns() as $p ) {
			if ( '' !== (string) $p && false !== strpos( $path, strtolower( (string) $p ) ) ) {
				return (string) $p;
			}
		}
		return '';
	}

	/** A "not found" for a scanner-only address: counted; the third different one within an hour bans. */
	public static function count_404() {
		if ( ! is_404() ) {
			return;
		}
		$uri  = isset( $_SERVER['REQUEST_URI'] ) ? wp_sanitize_redirect( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : ''; // Address characters only (percent-encoding kept), compared with the patterns.
		$path = (string) wp_parse_url( $uri, PHP_URL_PATH );
		self::note( DoctorX_Hardening_Guard::ip(), $path );
	}

	/**
	 * Count one scanner-only address asked by one address (and ban at the limit).
	 *
	 * @param string $ip   Address.
	 * @param string $path Path asked for.
	 * @return bool Whether this made a ban.
	 */
	public static function note( $ip, $path ) {
		$hit = self::probe_of( $path );
		if ( '' === $hit || self::off_by_constant() || DoctorX_Hardening_Guard::never_paused( $ip ) || self::is_crawler() || DoctorX_Hardening_Guard::is_known( $ip ) ) {
			return false;
		}
		$ip = DoctorX_Hardening_Guard::key( $ip );
		$s    = DoctorX_Hardening_Guard::settings();
		$now  = time();
		$hits = get_option( self::HITS, array() );
		$hits = is_array( $hits ) ? $hits : array();
		foreach ( $hits as $one => $paths ) {
			$hits[ $one ] = array_filter(
				(array) $paths,
				static function ( $t ) use ( $now ) {
					return (int) $t > $now - HOUR_IN_SECONDS;
				}
			);
			if ( ! $hits[ $one ] ) {
				unset( $hits[ $one ] );
			}
		}
		$key                = substr( md5( strtolower( $path ) ), 0, 12 );
		$hits[ $ip ][ $key ] = $now;
		$made               = false;
		if ( count( $hits[ $ip ] ) >= (int) $s['probe_hits'] ) {
			unset( $hits[ $ip ] );
			/* translators: 1: how many, 2: the last address asked for */
			self::ban( $ip, $now + (int) $s['probe_days'] * DAY_IN_SECONDS, sprintf( __( '%1$d scanner-only addresses within an hour (the last: %2$s)', 'doctorx-hardening' ), (int) $s['probe_hits'], mb_substr( $path, 0, 80 ) ) );
			$made = true;
		}
		if ( count( $hits ) > 2000 ) {
			$hits = array_slice( $hits, -2000, null, true );
		}
		update_option( self::HITS, $hits, false );
		return $made;
	}

	/**
	 * Ban an address until a moment (also used for a ban by hand).
	 *
	 * @param string $ip    Address.
	 * @param int    $until Unix time.
	 * @param string $why   Why.
	 */
	public static function ban( $ip, $until, $why ) {
		$ip = DoctorX_Hardening_Guard::key( $ip );
		if ( false === filter_var( explode( '/', $ip, 2 )[0], FILTER_VALIDATE_IP ) ) {
			return;
		}
		$bans = self::bans();
		foreach ( $bans as $one => $b ) {
			if ( (int) $b['until'] <= time() ) {
				unset( $bans[ $one ] );
			}
		}
		$bans[ $ip ] = array( 'until' => (int) $until, 'why' => (string) $why, 'at' => time() );
		if ( count( $bans ) > self::MAX ) {
			uasort(
				$bans,
				static function ( $a, $b ) {
					return (int) $a['at'] <=> (int) $b['at'];
				}
			);
			$bans = array_slice( $bans, -self::MAX, null, true );
		}
		update_option( self::BANS, $bans, true );
		/**
		 * An address was banned for asking for scanner-only addresses.
		 *
		 * @param string $ip    Address.
		 * @param int    $until Unix time.
		 * @param string $why   Why.
		 */
		do_action( 'doctorx_hardening_address_banned', $ip, (int) $until, (string) $why );
	}

	/**
	 * Lift a ban ('' = every ban).
	 *
	 * @param string $ip Address or ''.
	 * @return int How many were lifted.
	 */
	public static function lift( $ip = '' ) {
		$bans = self::bans();
		$n    = 0;
		$ip   = '' === $ip ? '' : DoctorX_Hardening_Guard::key( $ip ); // An IPv6 address lifts its /64.
		foreach ( array_keys( $bans ) as $one ) {
			if ( '' === $ip || $one === $ip ) {
				unset( $bans[ $one ] );
				++$n;
			}
		}
		if ( $bans ) {
			update_option( self::BANS, $bans, true );
		} else {
			delete_option( self::BANS );
		}
		return $n;
	}

	/** @return array ip => ban, of the bans in force now. */
	public static function current() {
		return array_filter(
			self::bans(),
			static function ( $b ) {
				return (int) $b['until'] > time();
			}
		);
	}
}
