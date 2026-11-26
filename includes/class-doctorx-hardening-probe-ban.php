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
 * 0.16.0, also off until switched on: any "not found" counts too. An address that gets 40 "not found" answers within
 * five minutes (images, scripts, styles and fonts left out) is banned the same way. At most five such bans are made in
 * five minutes, and when more than 75 addresses reach the count in the same five minutes nobody is banned for it and the
 * screen says so (that is a broken link or a moved page, not scanners). The bans can go to Cloudflare by themselves.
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

	/** 0.16.0: the "any not found" count of the current five minutes (bans made, addresses that reached the count). */
	const ANY = 'doctorx_hardening_any404';

	/** Seconds of the "any not found" window. */
	const ANY_WINDOW = 300;

	/** At most this many bans by the "any not found" count in one window. */
	const ANY_BANS = 5;

	/** More addresses than this reaching the count in one window: nobody is banned for it in that window. */
	const ANY_SANE = 75;

	/** Proxies that are not named, seen by an administrator (address => when), kept under this option name. */
	const UNNAMED = 'doctorx_hardening_wl_unnamed';

	/** @return int[] The proxies that are not named, seen in the last 30 days (address => when). */
	public static function unnamed() {
		$v = get_option( self::UNNAMED, array() );
		$v = is_array( $v ) ? $v : array();
		$t = time() - 30 * DAY_IN_SECONDS;
		return array_filter(
			array_map( 'intval', $v ),
			static function ( $at ) use ( $t ) {
				return $at > $t;
			}
		);
	}

	/**
	 * An administrator's request came through a proxy that is not named: remember its address (the "not found" count
	 * does not count it, since everybody behind it has that one address).
	 *
	 * @return string The proxy's address, or ''.
	 */
	public static function remember_unnamed() {
		$at = DoctorX_Hardening_Guard::unnamed_proxy();
		if ( '' === $at || ! current_user_can( 'manage_options' ) ) {
			return '';
		}
		$list = self::unnamed();
		if ( ! isset( $list[ $at ] ) || $list[ $at ] < time() - DAY_IN_SECONDS ) {
			$list[ $at ] = time();
			arsort( $list );
			update_option( self::UNNAMED, array_slice( $list, 0, 10, true ), false );
		}
		return $at;
	}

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
		if ( DoctorX_Hardening_Guard::on( 'cf_bans_auto' ) ) {
			add_action( 'doctorx_hardening_address_banned', array( __CLASS__, 'send_soon' ) );
			add_action( 'doctorx_hardening_send_bans', array( __CLASS__, 'send_bans' ) );
		}
	}

	/** A ban was made: the list goes to Cloudflare a minute later, in the background (one run for many bans). */
	public static function send_soon() {
		$next = wp_next_scheduled( 'doctorx_hardening_send_bans' );
		if ( $next && $next <= time() + MINUTE_IN_SECONDS ) {
			return;
		}
		if ( $next ) {
			// The run set for when a ban ends comes sooner instead (it sends the whole list, ended bans taken away).
			wp_unschedule_event( $next, 'doctorx_hardening_send_bans' );
		}
		wp_schedule_single_event( time() + MINUTE_IN_SECONDS, 'doctorx_hardening_send_bans' );
	}

	/** Send the ban list to Cloudflare (while a Cloudflare token is saved and its zone matches this site). */
	public static function send_bans() {
		if ( ! DoctorX_Hardening_Guard::on( 'cf_bans_auto' ) || ! DoctorX_Hardening_Guard::on( 'probe_ban' ) || '' === (string) DoctorX_Hardening_Cloudflare::token() ) {
			return;
		}
		$r = DoctorX_Hardening_Cloudflare::sync_bans( true );
		update_option( 'doctorx_hardening_bans_sent', array( 'at' => time(), 'ok' => ! is_wp_error( $r ) && empty( $r['failed'] ), 'done' => is_wp_error( $r ) ? 0 : (int) $r['done'] ), false );
		// 0.19.1: the list goes again a minute after the next ban ends, so Cloudflare takes it away then (and not only
		// when a later ban is sent).
		$ends = array();
		foreach ( self::bans() as $ban ) {
			if ( is_array( $ban ) && (int) ( $ban['until'] ?? 0 ) > time() ) {
				$ends[] = (int) $ban['until'];
			}
		}
		if ( $ends && ! wp_next_scheduled( 'doctorx_hardening_send_bans' ) ) {
			wp_schedule_single_event( min( $ends ) + MINUTE_IN_SECONDS, 'doctorx_hardening_send_bans' );
		}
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
		if ( DoctorX_Hardening_Guard::on( 'wave_watch' ) ) {
			DoctorX_Hardening_Wave::away();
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
		$ip   = DoctorX_Hardening_Guard::ip();
		if ( ! self::note( $ip, $path ) && DoctorX_Hardening_Guard::on( 'any404' ) && ! is_user_logged_in() ) {
			self::note_any( $ip, $path );
		}
	}

	/**
	 * Is a path a file a page loads by itself (an image, a script, a style, a font, a map)? A missing one is a broken
	 * page, not a scanner, and is never counted.
	 *
	 * @param string $path Path.
	 * @return bool
	 */
	public static function is_page_file( $path ) {
		return (bool) preg_match( '/\.(map|js|css|png|jpe?g|gif|webp|svg|ico|woff2?|ttf|eot|pbf|mp4|webm|avif|json)$/i', (string) $path );
	}

	/** The "any not found" state of the window in force: array( w, bans, over, stopped ). */
	public static function any_state() {
		self::fresh( self::ANY );
		$st = get_option( self::ANY, array() );
		$st = is_array( $st ) ? $st : array();
		$w  = (int) floor( time() / self::ANY_WINDOW );
		if ( (int) ( $st['w'] ?? -1 ) !== $w ) {
			$st = array( 'w' => $w, 'bans' => 0, 'over' => 0, 'stopped' => (int) ( $st['stopped'] ?? 0 ) );
		}
		return $st;
	}

	/**
	 * Count one "not found" of any kind for one address (and ban at the limit, within the rails).
	 *
	 * @param string $ip   Address.
	 * @param string $path Path asked for.
	 * @return bool Whether this made a ban.
	 */
	public static function note_any( $ip, $path ) {
		if ( '' === (string) $ip || self::is_page_file( $path ) || self::off_by_constant() || DoctorX_Hardening_Guard::never_paused( $ip ) || self::is_crawler() || DoctorX_Hardening_Guard::is_known( $ip ) ) {
			return false;
		}
		if ( isset( self::unnamed()[ $ip ] ) ) {
			// A proxy that is not named (seen by an administrator on the settings screen): everybody behind it has this one
			// address, so one broken link would ban them all. Not counted until the proxy is named.
			return false;
		}
		$s    = DoctorX_Hardening_Guard::settings();
		$key  = DoctorX_Hardening_Guard::key( $ip );
		$name = 'doctorx_hardening_n4_' . substr( hash_hmac( 'sha256', $key, wp_salt( 'nonce' ) ), 0, 20 );
		$w    = (int) floor( time() / self::ANY_WINDOW );
		$held = self::lock( $name, 100 ); // Up to two seconds: one address sending many at once waits its turn.
		self::fresh( '_transient_' . $name );
		self::fresh( '_transient_timeout_' . $name );
		$c = get_transient( $name );
		$c = ( is_array( $c ) && (int) ( $c['w'] ?? -1 ) === $w ) ? $c : array( 'w' => $w, 'n' => 0 );
		++$c['n'];
		$reached = (int) $c['n'] === (int) $s['any404_hits'];
		set_transient( $name, $c, self::ANY_WINDOW * 2 );
		if ( $held ) {
			self::unlock( $name );
		}
		if ( ! $reached ) {
			return false;
		}
		// The rails (one lock for the whole site, only taken by an address that has just reached the count).
		$held = self::lock( self::ANY, 250 );
		$st   = self::any_state();
		++$st['over'];
		$ban = $st['over'] <= self::ANY_SANE && $st['bans'] < self::ANY_BANS;
		if ( $st['over'] > self::ANY_SANE ) {
			$st['stopped'] = time();
		}
		if ( $ban ) {
			++$st['bans'];
		}
		update_option( self::ANY, $st, false );
		if ( $ban ) {
			// Still under the lock, with the list read afresh: two bans at the same moment both stay on it.
			wp_cache_delete( 'alloptions', 'options' );
			self::fresh( self::BANS );
			/* translators: 1: how many, 2: the last address asked for */
			self::ban( $key, time() + (int) $s['probe_days'] * DAY_IN_SECONDS, sprintf( __( '%1$d "not found" answers within five minutes (the last: %2$s)', 'doctorx-hardening' ), (int) $s['any404_hits'], mb_substr( (string) $path, 0, 80 ) ) );
		}
		if ( $held ) {
			self::unlock( self::ANY );
		}
		return $ban;
	}

	/**
	 * Read an option afresh next time: out of the cache, and off the list of options WordPress noted as missing
	 * ("notoptions"). Another process may have written it since, and add_option() trusts that list.
	 *
	 * @param string $option Option name.
	 */
	private static function fresh( $option ) {
		wp_cache_delete( $option, 'options' );
		$no = wp_cache_get( 'notoptions', 'options' );
		if ( is_array( $no ) && isset( $no[ $option ] ) ) {
			unset( $no[ $option ] );
			wp_cache_set( 'notoptions', $no, 'options' );
		}
	}

	/**
	 * Let a lock go (and keep its name off the list of missing options, which would grow with a persistent cache).
	 *
	 * @param string $key The lock's name (without _lk).
	 */
	private static function unlock( $key ) {
		delete_option( $key . '_lk' );
		self::fresh( $key . '_lk' );
	}

	/**
	 * A short lock held in an option (add_option is refused while the row exists).
	 *
	 * @param string $key   The lock's name (without _lk).
	 * @param int    $tries Tries 20 ms apart.
	 * @return bool Whether it is held (when not, the count goes on without it).
	 */
	private static function lock( $key, $tries ) {
		for ( $try = 0; $try < $tries; $try++ ) {
			self::fresh( $key . '_lk' );
			if ( add_option( $key . '_lk', (string) time(), '', false ) ) {
				return true;
			}
			if ( 0 === $try ) {
				// A lock left behind by a request that stopped half way is taken over after 10 seconds.
				$at = (int) get_option( $key . '_lk', 0 );
				if ( $at && $at < time() - 10 ) {
					self::unlock( $key );
					continue;
				}
			}
			usleep( 20000 );
		}
		return false;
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
