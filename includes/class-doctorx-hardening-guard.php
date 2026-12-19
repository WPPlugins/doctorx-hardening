<?php
/**
 * Sign-in guard (off until switched on, on Settings → Hardening → Sign-in and server).
 *
 * - Password-guess lockout: an internet address that fails to sign in five times in 24 hours may not sign in
 *   for 30 days; an address that tries an account name that does not exist is paused at once. An address an
 *   administrator signed in from in the last 30 days is only ever paused for an hour, so the owner cannot shut
 *   himself out for a month. Addresses on the trusted list, the server itself and private networks are never
 *   paused. Every number can be changed.
 * - One message for a wrong name and a wrong password (the sign-in page no longer says which names are real),
 *   and a "Lost your password?" answer that does not say whether an account exists.
 * - Optional small doors shut: application passwords, XML-RPC, author names in embeds, the WordPress version in
 *   the page head and in core file addresses.
 * - Two-step sign-in required for chosen roles from a chosen date (a reminder before it, the set-up screen after).
 *
 * The ways back, for an owner who is shut out (written on the settings screen and in readme.txt):
 *   - define( 'DOCTORX_HARDENING_NO_LOCKOUT', true ); in wp-config.php: nobody is paused, nobody is counted.
 *   - wp doctorx-hardening unlock <address>   or   wp doctorx-hardening unlock --all
 *   - wp doctorx-hardening guard off           (the whole sign-in guard off)
 *
 * Settings live in their own row, read only from the options WordPress loads with every page anyway: a site
 * where nothing was ever switched on pays no query for any of this.
 *
 * Addresses: REMOTE_ADDR. Behind a proxy (Cloudflare, a load balancer) the owner names the header the proxy
 * sets AND the proxy's own addresses; the header is believed only on requests that come from those addresses.
 * 0.13.0 (Feature Map row x.051), off until "Use the visitor's own address" is ticked: Cloudflare's published ranges
 * may be named as proxies too (kept current by the owner's Update button), and then the activity record and the
 * other DoctorX plugins (filter doctorx_visitor_ip) use the same address as the guard.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Guard {

	const OPTION = 'doctorx_hardening_guard';
	const LOCKS  = 'doctorx_hardening_locks';
	const CAP    = 5000;

	/**
	 * Cloudflare's published edge addresses (cloudflare.com/ips, October 2026). A request whose own address is one of
	 * these comes through Cloudflare on a server that does not pass on the visitor's address: that address is every
	 * visitor at once, so on a site behind Cloudflare it is never paused or banned (pausing it would shut out
	 * everybody behind that edge). See behind_cloudflare().
	 */
	const EDGES = '173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32';

	/** @var array|null Settings of this request (forgotten when the row changes). */
	private static $settings = null;

	/** Every setting of the sign-in guard and the server pages; everything off. */
	public static function defaults() {
		return array(
			'lockout'          => 0,
			'lock_fails'       => 5,
			'lock_hours'       => 24,
			'lock_days'        => 30,
			'soft_minutes'     => 60,
			'lock_names'       => 1,
			'trusted'          => '',
			'proxy_header'     => '',
			'proxies'          => '',
			'one_message'      => 0,
			'no_app_passwords' => 0,
			'no_xmlrpc'        => 0,
			'no_embed_author'  => 0,
			'hide_version'     => 0,
			'require_2fa'      => 0,
			'require_roles'    => array( 'administrator' ),
			'require_from'     => '',
			'mail_code'        => 0,
			'front_panel'      => 0,
			'front_wall'       => 0,
			'nocell_roles'     => array(),
			'door'             => 0,
			'door_slug'        => '',
			'probe_ban'        => 0,
			'probe_hits'       => 3,
			'probe_days'       => 7,
			'cf_purge'         => 0,
			'real_ip'          => 0,
			'proxy_cf'         => 0,
			'any404'           => 0,
			'any404_hits'      => 40,
			'cf_bans_auto'     => 0,
			'wave_watch'       => 0,
			'wave_ips'         => 300,
			'wave_mail'        => 0,
			'cf_apo'           => 0,
		);
	}

	/**
	 * The saved settings, filled from the defaults. Read from the options WordPress has already loaded; when the
	 * row is not among them (never saved), the defaults: no query is made either way.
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
		self::$settings = self::within_limits( array_merge( self::defaults(), $saved ) );
		return self::$settings;
	}

	/**
	 * The numbers inside their limits and the roles as a plain list. settings() reads through here and save() stores
	 * through here, so the row holds the same values in the same types whoever wrote it: Settings, Hardening with what
	 * its form posted, or a switch turned from outside that screen.
	 *
	 * @param array $s Settings with every key of defaults().
	 * @return array
	 */
	private static function within_limits( array $s ) {
		foreach ( array( 'lock_fails' => array( 2, 100 ), 'lock_hours' => array( 1, 720 ), 'lock_days' => array( 1, 365 ), 'soft_minutes' => array( 5, 1440 ), 'probe_hits' => array( 2, 50 ), 'probe_days' => array( 1, 90 ), 'any404_hits' => array( 10, 500 ), 'wave_ips' => array( 20, 100000 ) ) as $k => $range ) {
			$s[ $k ] = min( $range[1], max( $range[0], (int) $s[ $k ] ) );
		}
		$s['require_roles'] = array_values( array_filter( array_map( 'sanitize_key', (array) $s['require_roles'] ) ) );
		$s['nocell_roles']  = array_values( array_filter( array_map( 'sanitize_key', (array) $s['nocell_roles'] ) ) );
		return $s;
	}

	/**
	 * The settings that are a switch. save() keeps each as 1 or 0.
	 *
	 * @return string[]
	 */
	public static function switches() {
		return array( 'lockout', 'lock_names', 'one_message', 'no_app_passwords', 'no_xmlrpc', 'no_embed_author', 'hide_version', 'require_2fa', 'mail_code', 'door', 'probe_ban', 'cf_purge', 'real_ip', 'proxy_cf', 'any404', 'cf_bans_auto', 'wave_watch', 'wave_mail', 'cf_apo', 'front_panel', 'front_wall' );
	}

	/** Save (always loaded with the site's other settings, so later reads cost nothing). */
	public static function save( array $s ) {
		$s = self::within_limits( array_intersect_key( array_merge( self::settings(), $s ), self::defaults() ) );
		foreach ( self::switches() as $k ) {
			$s[ $k ] = empty( $s[ $k ] ) ? 0 : 1;
		}
		update_option( self::OPTION, $s, true );
		if ( function_exists( 'wp_set_option_autoload' ) ) {
			wp_set_option_autoload( self::OPTION, true );
		}
		self::forget();
	}

	/**
	 * Turn one switch and take the steps that follow, as Settings, Hardening does after its save. Every caller that
	 * turns a switch from outside that screen comes through here: the switch filter below and the plugin's own WP-CLI
	 * commands (with no user). Who may turn it is the caller's matter.
	 *
	 * @param string $key A switch of defaults(), such as 'probe_ban'.
	 * @param bool   $on  The state asked for.
	 */
	public static function switch_to( $key, $on ) {
		$key = (string) $key;
		if ( ! in_array( $key, self::switches(), true ) ) {
			return; // Not a switch (a list, an address, a number): left as it is.
		}
		// What this request read earlier may be another site's row (a network, switch_to_blog()): read this site's.
		self::forget();
		$old = self::settings();
		self::save( array( $key => $on ? 1 : 0 ) );
		self::saved( $old, self::settings() );
		self::forget();
	}

	/**
	 * What follows a save of the switches (Settings, Hardening, and every switch turned through switch_to()).
	 *
	 * @param array $old The settings before.
	 * @param array $now The settings saved.
	 */
	public static function saved( array $old, array $now ) {
		// The probe ban switched off: the probes counted so far are forgotten, so switched on again it starts afresh.
		if ( empty( $now['probe_ban'] ) && ! empty( $old['probe_ban'] ) ) {
			delete_option( DoctorX_Hardening_Probe_Ban::HITS );
		}
		// 0.16.0: the "not found" count, the wave counts and a waiting send to Cloudflare are forgotten when switched off.
		if ( ( empty( $now['any404'] ) || empty( $now['probe_ban'] ) ) && ( ! empty( $old['any404'] ) && ! empty( $old['probe_ban'] ) ) ) {
			delete_option( DoctorX_Hardening_Probe_Ban::ANY );
		}
		if ( empty( $now['cf_bans_auto'] ) && ! empty( $old['cf_bans_auto'] ) ) {
			wp_clear_scheduled_hook( 'doctorx_hardening_send_bans' );
		}
		if ( empty( $now['wave_watch'] ) && ! empty( $old['wave_watch'] ) ) {
			DoctorX_Hardening_Wave::forget();
		}
		if ( empty( $now['wave_mail'] ) && ! empty( $old['wave_mail'] ) ) {
			wp_unschedule_hook( 'doctorx_hardening_wave_mail' ); // Every waiting mail, whatever window it names.
		}
	}

	/** Forget what was read in this request (after a save, or in a check that changes the row). */
	public static function forget() {
		self::$settings = null;
	}

	public static function on( $key ) {
		$s = self::settings();
		return ! empty( $s[ $key ] );
	}

	public static function init() {
		add_action( 'update_option_' . self::OPTION, array( __CLASS__, 'forget' ) );
		add_action( 'add_option_' . self::OPTION, array( __CLASS__, 'forget' ) );
		add_filter( 'doctorx_command_center_switches', array( __CLASS__, 'command_center_switches' ) );
		$s = self::settings();
		if ( ! empty( $s['lockout'] ) ) {
			add_filter( 'authenticate', array( __CLASS__, 'refuse_paused' ), 99, 3 );
			add_action( 'wp_login_failed', array( __CLASS__, 'failed' ), 10, 2 );
		}
		if ( ! empty( $s['lockout'] ) || ! empty( $s['probe_ban'] ) ) {
			// Where administrators sign in from: only ever paused for a short while, and never banned by the probe ban.
			add_action( 'wp_login', array( __CLASS__, 'signed_in' ), 10, 2 );
		}
		if ( ! empty( $s['one_message'] ) ) {
			add_filter( 'wp_login_errors', array( __CLASS__, 'one_message' ), 20 );
		}
		if ( ! empty( $s['no_app_passwords'] ) ) {
			add_filter( 'wp_is_application_passwords_available', '__return_false' );
		}
		if ( ! empty( $s['no_xmlrpc'] ) ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
			add_filter( 'xmlrpc_methods', array( __CLASS__, 'no_xmlrpc_methods' ) );
			// Nothing in the pages points there any more: the RSD link (EditURI, xmlrpc.php?rsd) in the head and the
			// X-Pingback header would offer crawlers and other sites a door that answers nothing (or 403 where the
			// server or Cloudflare refuses xmlrpc.php: a Search Console "Blocked due to access forbidden" alert).
			remove_action( 'wp_head', 'rsd_link' );
			add_filter( 'wp_headers', array( __CLASS__, 'no_pingback_header' ), 99 );
		}
		if ( ! empty( $s['no_embed_author'] ) ) {
			add_filter( 'oembed_response_data', array( __CLASS__, 'no_embed_author' ) );
		}
		if ( ! empty( $s['hide_version'] ) ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string' );
			add_filter( 'style_loader_src', array( __CLASS__, 'no_core_version' ), 9999 );
			add_filter( 'script_loader_src', array( __CLASS__, 'no_core_version' ), 9999 );
		}
		if ( ! empty( $s['require_2fa'] ) ) {
			add_action( 'admin_init', array( __CLASS__, 'require_two_step' ), 1 );
			add_action( 'admin_notices', array( __CLASS__, 'require_two_step_notice' ) );
			add_filter( 'login_redirect', array( __CLASS__, 'set_up_after_sign_in' ), 99, 3 );
		}
		if ( ! empty( $s['door'] ) ) {
			DoctorX_Hardening_Door::init();
		}
		if ( ! empty( $s['probe_ban'] ) ) {
			DoctorX_Hardening_Probe_Ban::init();
		}
		if ( ! empty( $s['cf_purge'] ) ) {
			DoctorX_Hardening_Cloudflare::init_purge();
		}
		if ( ! empty( $s['real_ip'] ) ) {
			// Every DoctorX plugin then counts and records the visitor by this same answer (DoctorX Visitor Address
			// gives this filter the last word). Early, so a host's own filter can still change it after.
			add_filter( 'doctorx_visitor_ip', array( __CLASS__, 'visitor_ip' ), 1, 2 );
		}
		if ( ! empty( $s['wave_watch'] ) ) {
			DoctorX_Hardening_Wave::init();
		}
		if ( ! empty( $s['cf_apo'] ) ) {
			add_action( 'init', array( __CLASS__, 'send_apo_header' ) );
			add_filter( 'nocache_headers', array( __CLASS__, 'apo_no_cache' ), PHP_INT_MAX );
		}
	}

	/**
	 * The Cloudflare APO header (0.16.0, while "Tell Cloudflare APO which pages it may keep" is ticked): Cloudflare's
	 * Automatic Platform Optimization keeps a page at its edge only when the site says so with cf-edge-cache. Pages
	 * for visitors who are not signed in may be kept, a signed-in person's pages are not. Other code can change the
	 * answer with the filter doctorx_hardening_cf_apo_cache.
	 */
	public static function send_apo_header() {
		if ( headers_sent() ) {
			return;
		}
		header( 'cf-edge-cache: ' . self::apo_value() );
	}

	/**
	 * Filter nocache_headers (while the APO header is on): a page sent as "never keep me" (a cart, an account or portal
	 * page kept by its own cookie, a 404) also tells Cloudflare APO no-cache. The header of the same name sent at init is
	 * replaced.
	 *
	 * @param array $headers Header name => value.
	 * @return array
	 */
	public static function apo_no_cache( $headers ) {
		$headers                  = is_array( $headers ) ? $headers : array();
		$headers['cf-edge-cache'] = 'no-cache';
		return $headers;
	}

	/** The value of the cf-edge-cache header for this request. */
	public static function apo_value() {
		/**
		 * Whether Cloudflare APO may keep this page at its edge.
		 *
		 * @param bool $cache True for a visitor who is not signed in.
		 */
		$cache = (bool) apply_filters( 'doctorx_hardening_cf_apo_cache', ! is_user_logged_in() );
		return $cache ? 'cache,platform=wordpress' : 'no-cache';
	}

	/**
	 * Filter doctorx_visitor_ip (only while "Use the visitor's own address" is ticked): the guard's answer.
	 *
	 * @param string $ip     What DoctorX Visitor Address worked out.
	 * @param string $remote REMOTE_ADDR.
	 * @return string
	 */
	public static function visitor_ip( $ip, $remote = '' ) {
		$mine = self::ip();
		return '' !== $mine ? $mine : $ip;
	}

	/** Ranges that are not public internet addresses (RFC 6890 and the like): never in a list of Cloudflare's edges. */
	const NOT_PUBLIC = '0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3 ::/8 64:ff9b::/96 100::/64 2001::/23 2001:db8::/32 2002::/16 fc00::/7 fe80::/10 ff00::/8';

	/** The option that keeps Cloudflare's list as the owner last fetched it (none until the Update button is pressed). */
	const CF_RANGES = 'doctorx_hardening_cf_ranges';

	/**
	 * Cloudflare's published ranges: the list the owner last fetched with the Update button, or the one the plugin came
	 * with (EDGES).
	 *
	 * @return string[]
	 */
	public static function cf_ranges() {
		$all  = wp_load_alloptions();
		$kept = isset( $all[ self::CF_RANGES ] ) ? get_option( self::CF_RANGES, array() ) : array();
		if ( is_array( $kept ) && ! empty( $kept['list'] ) && is_array( $kept['list'] ) ) {
			return array_values( array_map( 'strval', $kept['list'] ) );
		}
		return preg_split( '/\s+/', self::EDGES, -1, PREG_SPLIT_NO_EMPTY );
	}

	/** @return int When the owner last fetched Cloudflare's list (0: never, the list this version was made with). */
	public static function cf_ranges_at() {
		$kept = get_option( self::CF_RANGES, array() );
		return is_array( $kept ) && isset( $kept['at'] ) ? (int) $kept['at'] : 0;
	}

	/**
	 * Fetch Cloudflare's published address lists (api.cloudflare.com/client/v4/ips, which needs no token) and keep them,
	 * only when the owner presses Update. A list that does not look right (fewer than ten ranges, an entry that is no
	 * range) is not kept: the list before stays.
	 *
	 * @return true|WP_Error
	 */
	public static function update_cf_ranges() {
		if ( ! DoctorX_Hardening_Activity_Forward::may_send() ) {
			return new WP_Error( 'drxh_cf_ranges', __( 'This website is set up not to send to outside services, so Cloudflare\'s list was not fetched. The list before is kept.', 'doctorx-hardening' ) );
		}
		$wrong = new WP_Error( 'drxh_cf_ranges', __( 'Cloudflare\'s list did not look right, so it was not kept. The list before is kept.', 'doctorx-hardening' ) );
		$res   = wp_safe_remote_get( 'https://api.cloudflare.com/client/v4/ips', array( 'timeout' => 10, 'redirection' => 1, 'limit_response_size' => 65536 ) );
		if ( is_wp_error( $res ) || 200 !== (int) wp_remote_retrieve_response_code( $res ) ) {
			return new WP_Error( 'drxh_cf_ranges', __( 'Cloudflare\'s list could not be fetched just now. The list before is kept.', 'doctorx-hardening' ) );
		}
		$json = json_decode( (string) wp_remote_retrieve_body( $res ), true );
		if ( ! is_array( $json ) || empty( $json['success'] ) || ! isset( $json['result'] ) || ! is_array( $json['result'] ) ) {
			return $wrong;
		}
		$list = array();
		foreach ( array( 'ipv4_cidrs', 'ipv6_cidrs' ) as $k ) {
			foreach ( isset( $json['result'][ $k ] ) && is_array( $json['result'][ $k ] ) ? $json['result'][ $k ] : array() as $line ) {
				$parts = explode( '/', (string) $line, 2 );
				$max   = false !== strpos( $parts[0], ':' ) ? 128 : 32;
				if ( 2 !== count( $parts ) || false === filter_var( $parts[0], FILTER_VALIDATE_IP ) || ! ctype_digit( $parts[1] ) || (int) $parts[1] > $max || (int) $parts[1] < 8 ) {
					return $wrong;
				}
				// A private, shared or reserved range (or one that holds such a range) is no Cloudflare edge: believed, it
				// would let anybody on that network name any visitor. Such a list is not kept, the list before stays.
				if ( ( 32 === $max && (int) $parts[1] < 11 ) || ( 128 === $max && (int) $parts[1] < 12 ) || self::in_list( $parts[0], self::NOT_PUBLIC ) ) {
					return $wrong;
				}
				foreach ( preg_split( '/\s+/', self::NOT_PUBLIC, -1, PREG_SPLIT_NO_EMPTY ) as $bad ) {
					if ( self::in_list( explode( '/', $bad, 2 )[0], (string) $line ) ) {
						return $wrong;
					}
				}
				$list[] = (string) $line;
			}
		}
		$list = array_values( array_unique( $list ) );
		if ( count( $list ) < 10 ) {
			return $wrong;
		}
		update_option( self::CF_RANGES, array( 'list' => $list, 'at' => time() ), true );
		return true;
	}

	/**
	 * The guard's simple switches, for DoctorX Command Center's switch panel. (The hidden door is not one of them:
	 * it needs its address and a person who has written it down.)
	 *
	 * @param array $rows Rows so far.
	 * @return array
	 */
	public static function command_center_switches( $rows ) {
		$rows = is_array( $rows ) ? $rows : array();
		foreach ( array(
			'lockout'   => array( __( 'Hardening: password-guess lockout', 'doctorx-hardening' ), __( 'Off: an address may keep guessing passwords. Addresses paused now can sign in again.', 'doctorx-hardening' ) ),
			'probe_ban' => array( __( 'Hardening: probe ban', 'doctorx-hardening' ), __( 'Off: scanners are no longer banned, and banned addresses are let in again.', 'doctorx-hardening' ) ),
		) as $key => $words ) {
			$rows[ 'hardening_' . $key ] = array(
				'label' => $words[0],
				'help'  => $words[1],
				'risk'  => 'site',
				'get'   => static function () use ( $key ) {
					return DoctorX_Hardening_Guard::on( $key );
				},
				'set'   => static function ( $on ) use ( $key ) {
					// The same steps as Settings, Hardening after its save (the counted probes go with the probe ban).
					DoctorX_Hardening_Guard::switch_to( $key, $on );
				},
			);
		}
		return $rows;
	}

	/* ------------------------------------------------------------------ who is asking */

	/**
	 * The visitor's address: REMOTE_ADDR, or the proxy's header when the request came from a proxy the owner named.
	 *
	 * @return string '' when none can be read.
	 */
	public static function ip() {
		$s      = self::settings();
		$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? trim( sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) ) : ''; // Then checked as an address below.
		$remote = self::plain( $remote, false );
		$header = (string) $s['proxy_header'];
		$list   = (string) $s['proxies'];
		if ( ! empty( $s['real_ip'] ) && ! empty( $s['proxy_cf'] ) && '' !== $remote ) {
			// Cloudflare's ranges are the site's proxies too: a request from one of them names its visitor in
			// CF-Connecting-IP (Cloudflare writes it itself, a visitor cannot choose it).
			$cf = implode( "\n", self::cf_ranges() );
			if ( self::in_list( $remote, $cf ) ) {
				$one = isset( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ? self::plain( sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ) ) : ''; // Checked as one address.
				return '' !== $one ? $one : $remote;
			}
			$list .= "\n" . $cf; // Behind the host's own proxy too: a Cloudflare hop in its header is passed over.
		}
		if ( '' === $remote || '' === $header || ! in_array( $header, array( 'HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_TRUE_CLIENT_IP' ), true ) ) {
			return $remote;
		}
		if ( ! self::in_list( $remote, (string) $s['proxies'] ) ) {
			return $remote; // Not from the owner's proxy: the header could be anybody's.
		}
		$raw = isset( $_SERVER[ $header ] ) ? sanitize_text_field( wp_unslash( $_SERVER[ $header ] ) ) : ''; // Each address in it is checked below.
		$hops = array_reverse( array_map( 'trim', explode( ',', $raw ) ) );
		foreach ( $hops as $hop ) {
			// The nearest address that is not one of the owner's proxies (X-Forwarded-For grows from left to right).
			$hop = self::plain( $hop, true );
			if ( '' === $hop ) {
				// A hop a proxy wrote that is no address ("unknown"): what is left of it is the visitor's own words, so
				// the proxy's own address is counted.
				return $remote;
			}
			if ( ! self::in_list( $hop, $list ) ) {
				return $hop;
			}
		}
		return $remote;
	}

	/**
	 * The proxy this request came through when it is not named (0.13.0): the request carries a forwarded header that was
	 * not believed, from a public address that is not on the trusted list. Everybody who comes through such a proxy has
	 * its one address, so a limit per visitor would count them all as one.
	 *
	 * @return string The proxy's address, or '' (no forwarded header, a proxy named here, or a private address).
	 */
	public static function unnamed_proxy() {
		$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? self::plain( sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) ) : ''; // Checked as one address.
		if ( '' === $remote ) {
			return '';
		}
		$sent = false;
		foreach ( array( 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP', 'HTTP_TRUE_CLIENT_IP', 'HTTP_FORWARDED' ) as $h ) {
			$sent = $sent || ( isset( $_SERVER[ $h ] ) && is_string( $_SERVER[ $h ] ) && '' !== trim( sanitize_text_field( wp_unslash( $_SERVER[ $h ] ) ) ) );
		}
		if ( ! $sent || self::ip() !== $remote || false === filter_var( $remote, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) || self::in_list( $remote, self::trusted_text() ) ) {
			return '';
		}
		return $remote;
	}

	/**
	 * An address as the guard and the activity record compare it: an IPv4 address written the IPv6 way
	 * (::ffff:203.0.113.9, what a server listening on IPv6 for both gives, in any spelling such as ::FFFF:cb00:7109)
	 * as plain IPv4, and for a proxy's hop the port some proxies add (203.0.113.9:51234, [2001:db8::9]:443) left off.
	 *
	 * @param string $ip        What was read.
	 * @param bool   $with_port A port may follow the address.
	 * @return string '' when it is no address.
	 */
	public static function plain( $ip, $with_port = false ) {
		$ip = trim( (string) $ip );
		if ( $with_port && preg_match( '/^\[([0-9a-fA-F:.]+)\](?::\d{1,5})?$/', $ip, $m ) ) {
			$ip = $m[1];
		} elseif ( $with_port && preg_match( '/^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$/', $ip, $m ) ) {
			$ip = $m[1];
		}
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return '';
		}
		if ( false !== strpos( $ip, ':' ) ) {
			$bin = inet_pton( $ip );
			if ( false !== $bin && 16 === strlen( $bin ) && str_repeat( "\0", 10 ) . "\xff\xff" === substr( $bin, 0, 12 ) ) {
				return (string) inet_ntop( substr( $bin, 12 ) );
			}
		}
		return $ip;
	}

	/**
	 * Is an address in a list of addresses and ranges (one per line or comma: 203.0.113.7, 198.51.100.0/24, 2001:db8::/32)?
	 *
	 * @param string $ip   Address.
	 * @param string $list The list.
	 * @return bool
	 */
	public static function in_list( $ip, $list ) {
		$plain = self::plain( $ip );
		$bin   = '' !== $plain ? inet_pton( $plain ) : false;
		if ( false === $bin ) {
			return false;
		}
		foreach ( preg_split( '/[\s,]+/', (string) $list, -1, PREG_SPLIT_NO_EMPTY ) as $item ) {
			$parts = explode( '/', $item, 2 );
			// An entry written the IPv6 way for IPv4 (::ffff:198.51.100.0/120) is read as IPv4 (198.51.100.0/24).
			$one = self::plain( $parts[0] );
			$net = '' !== $one ? inet_pton( $one ) : false;
			if ( false === $net || strlen( $net ) !== strlen( $bin ) ) {
				continue;
			}
			$bits = isset( $parts[1] ) ? (int) $parts[1] - ( $one !== $parts[0] && 4 === strlen( $net ) && false !== strpos( $parts[0], ':' ) ? 96 : 0 ) : strlen( $bin ) * 8;
			if ( $bits < 0 ) {
				continue; // ::ffff:198.51.100.0/24 (the IPv4 prefix kept by mistake) holds nothing, not every IPv4 address.
			}
			$bits = min( strlen( $bin ) * 8, $bits );
			$full = intdiv( $bits, 8 );
			if ( substr( $bin, 0, $full ) !== substr( $net, 0, $full ) ) {
				continue;
			}
			$rest = $bits % 8;
			if ( 0 === $rest || ( ( ord( $bin[ $full ] ) ^ ord( $net[ $full ] ) ) & ( 0xFF << ( 8 - $rest ) ) & 0xFF ) === 0 ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The key an address is counted, paused and banned under: the address itself, and for IPv6 its /64 network
	 * (one household or one server gets a whole /64 and can take a new address in it for every try).
	 *
	 * @param string $ip Address.
	 * @return string
	 */
	public static function key( $ip ) {
		$ip  = (string) $ip;
		$one = self::plain( $ip );
		$ip  = '' !== $one ? $one : $ip; // ::ffff:203.0.113.9 is counted as 203.0.113.9, not with every IPv4 address.
		$bin = false !== filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ? @inet_pton( $ip ) : false; // phpcs:ignore WordPress.PHP.NoSilencedErrors
		if ( false === $bin || 16 !== strlen( $bin ) ) {
			return $ip;
		}
		return inet_ntop( substr( $bin, 0, 8 ) . str_repeat( "\0", 8 ) ) . '/64';
	}

	/**
	 * The trusted list as Cloudflare and a web server read it: addresses and ranges as the guard reads them, an entry
	 * written the IPv6 way for IPv4 given as IPv4, and entries that hold nothing left out. The addresses code adds
	 * (doctorx_hardening_trusted_addresses) are in it too, as the guard never pauses them either.
	 *
	 * @return string[]
	 */
	public static function trusted_set() {
		$out = array();
		foreach ( preg_split( '/[\s,]+/', self::trusted_text(), -1, PREG_SPLIT_NO_EMPTY ) as $item ) {
			$parts = explode( '/', $item, 2 );
			if ( false === filter_var( $parts[0], FILTER_VALIDATE_IP ) || ( isset( $parts[1] ) && ! ctype_digit( $parts[1] ) ) ) {
				continue;
			}
			$one = self::plain( $parts[0] );
			if ( false !== strpos( $parts[0], ':' ) && false === strpos( $one, ':' ) ) {
				/* Written the IPv6 way for IPv4 (::ffff:198.51.100.0/120): Cloudflare and the web server see an IPv4 visitor
				   as 198.51.100.7, so the entry is given as 198.51.100.0/24, as the guard reads it. Below /96 it holds nothing. */
				if ( isset( $parts[1] ) && (int) $parts[1] < 96 ) {
					continue;
				}
				$item = $one . ( isset( $parts[1] ) ? '/' . ( (int) $parts[1] - 96 ) : '' );
				$parts = explode( '/', $item, 2 );
			}
			if ( isset( $parts[1] ) && (int) $parts[1] > ( false !== strpos( $parts[0], ':' ) ? 128 : 32 ) ) {
				continue; // A prefix longer than the address: Cloudflare would refuse the whole rule, nginx the whole file.
			}
			$out[] = $item;
		}
		return array_values( array_unique( $out ) );
	}

	/** Is an address one of Cloudflare's edges (see EDGES)? */
	public static function is_edge( $ip ) {
		return self::in_list( (string) $ip, self::EDGES );
	}

	/** When a request that only Cloudflare's proxy can send was last seen here (see behind_cloudflare()). */
	const CF_SEEN = 'doctorx_hardening_cf_seen';

	/**
	 * Is this site behind Cloudflare? Only then is an edge address spared: on a site that is not, the same addresses
	 * are Cloudflare's own services (a Worker sends from them), so a guesser could send every try through a Worker and
	 * never be paused. Yes when the owner named Cloudflare (its header as the proxy header, an edge on the proxies list,
	 * or a Cloudflare token saved), or when a request for this site's own name came from an edge with Cloudflare's
	 * CF-Connecting-IP or CF-Ray and without CF-Worker in the last 30 days. Cloudflare adds CF-Worker to every request
	 * a Worker sends and a Worker cannot take it off, so only Cloudflare's proxy, in front of this site, sends such a
	 * request.
	 *
	 * @return bool
	 */
	public static function behind_cloudflare() {
		$s     = self::settings();
		$named = 'HTTP_CF_CONNECTING_IP' === (string) $s['proxy_header'];
		foreach ( preg_split( '/[\s,]+/', (string) $s['proxies'], -1, PREG_SPLIT_NO_EMPTY ) as $item ) {
			$named = $named || self::is_edge( explode( '/', $item, 2 )[0] );
		}
		$named = $named || ( class_exists( 'DoctorX_Hardening_Cloudflare' ) && DoctorX_Hardening_Cloudflare::connected() );
		if ( ! $named ) {
			$seen   = (int) get_option( self::CF_SEEN, 0 );
			$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? self::plain( sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) ) : ''; // Only compared with the edge list.
			$host   = isset( $_SERVER['HTTP_HOST'] ) ? strtolower( preg_replace( '/:\d+$/', '', sanitize_text_field( wp_unslash( $_SERVER['HTTP_HOST'] ) ) ) ) : ''; // Only compared with the site's own names.
			$own    = array_filter( array( wp_parse_url( home_url( '/' ), PHP_URL_HOST ), wp_parse_url( site_url( '/' ), PHP_URL_HOST ) ) );
			// For this site's own name: somebody else's Cloudflare zone pointed at this server sends its own name.
			$proxied = '' !== $remote && ( ! empty( $_SERVER['HTTP_CF_CONNECTING_IP'] ) || ! empty( $_SERVER['HTTP_CF_RAY'] ) ) && empty( $_SERVER['HTTP_CF_WORKER'] ) && in_array( $host, array_map( 'strtolower', $own ), true ) && self::is_edge( $remote );
			if ( $proxied && $seen < time() - DAY_IN_SECONDS ) {
				$seen = time();
				update_option( self::CF_SEEN, $seen, false ); // Written at most once a day.
			}
			$named = $proxied || $seen > time() - 30 * DAY_IN_SECONDS;
		}
		/**
		 * Is the site behind Cloudflare (its edge addresses are then never paused or banned)?
		 *
		 * @param bool $behind What the settings and the requests seen say.
		 */
		return (bool) apply_filters( 'doctorx_hardening_behind_cloudflare', $named );
	}

	/**
	 * Did an administrator sign in from this address (its /64 for IPv6) in the last 30 days?
	 *
	 * @param string $ip Address.
	 * @return bool
	 */
	public static function is_known( $ip ) {
		$r = self::record();
		$k = self::key( $ip );
		return isset( $r['known'][ $k ] ) && (int) $r['known'][ $k ] > time() - 30 * DAY_IN_SECONDS;
	}

	/**
	 * Addresses that are never paused: none at all, the server itself and private networks (the site's own tools),
	 * Cloudflare's edges on a site behind Cloudflare (the server then does not see the visitor), and the trusted list.
	 *
	 * @param string $ip Address.
	 * @return bool
	 */
	public static function never_paused( $ip ) {
		$one = self::plain( $ip );
		$ip  = '' !== $one ? $one : (string) $ip; // ::ffff:10.0.0.5 is the private 10.0.0.5.
		if ( '' === $ip || false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) || ( self::is_edge( $ip ) && self::behind_cloudflare() ) ) {
			return true;
		}
		return self::in_list( $ip, self::trusted_text() );
	}

	/** The trusted list on the settings screen (its host names as the address each points to now) with the addresses code adds, one per line. */
	public static function trusted_text() {
		/**
		 * Addresses that may never be paused, beyond the trusted list on the settings screen (for example an office
		 * address another tool keeps current).
		 *
		 * @param string[] $extra Addresses or ranges.
		 */
		$extra = (array) apply_filters( 'doctorx_hardening_trusted_addresses', array() );
		$own   = (string) self::settings()['trusted'];
		// A host name on the list is read as the one address it points to now (a list without a name is as it was).
		if ( class_exists( 'DoctorX_Hardening_Trusted_Names', false ) ) {
			$own = DoctorX_Hardening_Trusted_Names::swap( $own );
		}
		return $own . "\n" . implode( "\n", array_map( 'strval', $extra ) );
	}

	/**
	 * Is the lockout working right now? Off when switched off, when the wp-config line says so, and where
	 * Wordfence's own sign-in lockout or another sign-in lockout runs (a visitor is never judged by two counters,
	 * and a pause is never lifted on one side while the other still holds it).
	 *
	 * @return string '' when it works, else why not: 'off', 'constant', 'wordfence', 'other'.
	 */
	public static function lockout_state() {
		if ( ! self::on( 'lockout' ) ) {
			return 'off';
		}
		if ( defined( 'DOCTORX_HARDENING_NO_LOCKOUT' ) && DOCTORX_HARDENING_NO_LOCKOUT ) {
			return 'constant';
		}
		if ( class_exists( 'wfConfig', false ) && is_callable( array( 'wfConfig', 'get' ) ) && wfConfig::get( 'loginSecurityEnabled' ) ) {
			return 'wordfence';
		}
		/**
		 * Whether another sign-in lockout counts failed sign-ins on this site (the product then stands aside).
		 * DoctorX's own login-guard must-use file (drx-login-guard.php) is recognised without it.
		 *
		 * @param bool $other False by default.
		 */
		if ( function_exists( 'drx_lg_locked_until' ) || apply_filters( 'doctorx_hardening_other_lockout', false ) ) {
			return 'other';
		}
		return '';
	}

	/* ------------------------------------------------------------------ the record */

	/** @return array ips => array( f => times, u => until, w => why, k => soft (bool) ), known => ip => time. */
	public static function record() {
		$r = get_option( self::LOCKS, array() );
		$r = is_array( $r ) ? $r : array();
		foreach ( array( 'ips', 'known' ) as $k ) {
			$r[ $k ] = isset( $r[ $k ] ) && is_array( $r[ $k ] ) ? $r[ $k ] : array();
		}
		return $r;
	}

	/**
	 * Keep the record small: failures older than the window, locks that ended, known addresses older than 30 days
	 * go; at most 5,000 addresses (the most recently seen stay).
	 *
	 * @param array $r The record.
	 */
	public static function keep( array $r ) {
		$s   = self::settings();
		$now = time();
		$win = (int) $s['lock_hours'] * HOUR_IN_SECONDS;
		foreach ( $r['ips'] as $ip => $e ) {
			$fails = array_values(
				array_filter(
					isset( $e['f'] ) ? (array) $e['f'] : array(),
					static function ( $t ) use ( $now, $win ) {
						return (int) $t > $now - $win;
					}
				)
			);
			if ( ! $fails && (int) ( $e['u'] ?? 0 ) <= $now ) {
				unset( $r['ips'][ $ip ] );
				continue;
			}
			$r['ips'][ $ip ]['f'] = $fails;
		}
		foreach ( $r['known'] as $ip => $at ) {
			if ( (int) $at <= $now - 30 * DAY_IN_SECONDS ) {
				unset( $r['known'][ $ip ] );
			}
		}
		if ( count( $r['ips'] ) > self::CAP ) {
			$last = static function ( $e ) {
				return ! empty( $e['f'] ) ? (int) max( $e['f'] ) : (int) ( $e['u'] ?? 0 ) - 30 * DAY_IN_SECONDS;
			};
			uasort(
				$r['ips'],
				static function ( $a, $b ) use ( $last ) {
					return $last( $a ) <=> $last( $b );
				}
			);
			$r['ips'] = array_slice( $r['ips'], -self::CAP, null, true );
		}
		update_option( self::LOCKS, $r, false );
	}

	/**
	 * Until when an address is paused (0 = not paused).
	 *
	 * @param string $ip Address.
	 * @return int
	 */
	public static function paused_until( $ip ) {
		$r  = self::record();
		$ip = self::key( $ip );
		$u  = isset( $r['ips'][ $ip ]['u'] ) ? (int) $r['ips'][ $ip ]['u'] : 0;
		return $u > time() ? $u : 0;
	}

	/**
	 * Lift the pause of one address, or of every address ('' = all). Failures are forgotten too.
	 *
	 * @param string $ip Address, or ''.
	 * @return int How many addresses were lifted.
	 */
	public static function lift( $ip = '' ) {
		$r  = self::record();
		$n  = 0;
		$ip = '' === $ip ? '' : self::key( $ip ); // An IPv6 address lifts its /64.
		foreach ( array_keys( $r['ips'] ) as $one ) {
			if ( '' === $ip || $one === $ip ) {
				$n += (int) ( (int) ( $r['ips'][ $one ]['u'] ?? 0 ) > time() );
				unset( $r['ips'][ $one ] );
			}
		}
		self::keep( $r );
		// Where DoctorX's own login-guard must-use file counts instead (this lockout then stands aside), its pause of
		// the address goes too: "lifted" must mean the person can sign in again (review 2).
		if ( function_exists( 'drx_lg_state' ) && function_exists( 'drx_lg_save' ) ) {
			$o = drx_lg_state();
			$changed = false;
			foreach ( array( 'locks', 'fails' ) as $k ) {
				foreach ( array_keys( (array) $o[ $k ] ) as $one ) {
					if ( '' === $ip || self::key( (string) $one ) === $ip ) {
						if ( 'locks' === $k && (int) ( $o[ $k ][ $one ]['until'] ?? 0 ) > time() ) {
							++$n;
						}
						unset( $o[ $k ][ $one ] );
						$changed = true;
					}
				}
			}
			if ( $changed ) {
				drx_lg_save( $o );
			}
		}
		return $n;
	}

	/** @return array ip => array( until, why, soft ) of the addresses paused now, latest first. */
	public static function paused() {
		$out = array();
		foreach ( self::record()['ips'] as $ip => $e ) {
			if ( (int) ( $e['u'] ?? 0 ) > time() ) {
				$out[ $ip ] = array( 'until' => (int) $e['u'], 'why' => (string) ( $e['w'] ?? '' ), 'soft' => ! empty( $e['k'] ) );
			}
		}
		uasort(
			$out,
			static function ( $a, $b ) {
				return $b['until'] <=> $a['until'];
			}
		);
		return $out;
	}

	/* ------------------------------------------------------------------ the lockout */

	/**
	 * After every other check (priority 99): a paused address never signs in, whatever it types.
	 *
	 * @param WP_User|WP_Error|null $user     What the checks before said.
	 * @param string                $username Name typed.
	 * @return WP_User|WP_Error|null
	 */
	public static function refuse_paused( $user, $username = '', $password = '' ) {
		if ( '' === (string) $username || '' !== self::lockout_state() ) {
			return $user;
		}
		$ip = self::ip();
		if ( self::never_paused( $ip ) ) {
			return $user;
		}
		$until = self::paused_until( $ip );
		if ( ! $until ) {
			return $user;
		}
		return new WP_Error( 'drxh_paused', self::paused_words( $until ) );
	}

	/** What a paused visitor reads. */
	public static function paused_words( $until ) {
		/* translators: %s: "until 4:31 pm (about 14 mins from now)" */
		return sprintf( __( '<strong>Error:</strong> Signing in from your internet address is paused %s, after too many failed tries. If this is your own site, the site\'s administrator can lift the pause.', 'doctorx-hardening' ), esc_html( DoctorX_Hardening_Two_Step::until_words( $until ) ) );
	}

	/**
	 * A failed sign-in (a wrong password, an unknown name, a wrong two-step code after a right password).
	 *
	 * @param string        $username Name typed.
	 * @param WP_Error|null $error    Why it failed.
	 */
	public static function failed( $username, $error = null ) {
		if ( '' !== self::lockout_state() ) {
			return;
		}
		$code = $error instanceof WP_Error ? $error->get_error_code() : '';
		if ( 'drxh_paused' === $code ) {
			return; // Already paused: another try is not another failure (and does not make the pause longer).
		}
		if ( 'drxh_breached_password' === $code ) {
			return; // The right password, refused because it is known from a data breach (sign-in extras): not a guess.
		}
		$ip = self::ip();
		if ( self::never_paused( $ip ) || self::paused_until( $ip ) ) {
			return; // Already paused (whatever another plugin made of the refusal): not counted again, the pause not made longer.
		}
		$s     = self::settings();
		$now   = time();
		$r     = self::record();
		$known = self::is_known( $ip );
		$ip    = self::key( $ip );
		$e     = isset( $r['ips'][ $ip ] ) && is_array( $r['ips'][ $ip ] ) ? $r['ips'][ $ip ] : array( 'f' => array(), 'u' => 0 );
		$e['f'][] = $now;
		$win    = (int) $s['lock_hours'] * HOUR_IN_SECONDS;
		$recent = count(
			array_filter(
				(array) $e['f'],
				static function ( $t ) use ( $now, $win ) {
					return (int) $t > $now - $win;
				}
			)
		);
		$unknown = ! empty( $s['lock_names'] ) && in_array( $code, array( 'invalid_username', 'invalid_email' ), true );
		// A name on the list of blocked user names (sign-in extras), which is not an account here: paused at once, even from a known address.
		$listed  = in_array( $code, array( 'invalid_username', 'invalid_email' ), true ) && class_exists( 'DoctorX_Hardening_Login_Extras', false ) && DoctorX_Hardening_Login_Extras::blocked_name( $username );
		$why     = '';
		if ( $listed ) {
			/* translators: %s: the name that was typed (cut short) */
			$why = sprintf( __( 'tried a blocked user name (%s)', 'doctorx-hardening' ), mb_substr( sanitize_user( (string) $username ), 0, 40 ) );
		} elseif ( $unknown && ! $known ) {
			/* translators: %s: the name that was typed (cut short) */
			$why = sprintf( __( 'tried a name that is not an account here (%s)', 'doctorx-hardening' ), mb_substr( sanitize_user( (string) $username ), 0, 40 ) );
		} elseif ( $recent >= (int) $s['lock_fails'] ) {
			/* translators: 1: number of failed sign-ins, 2: number of hours */
			$why = sprintf( __( '%1$d failed sign-ins in %2$d hours', 'doctorx-hardening' ), $recent, (int) $s['lock_hours'] );
		}
		if ( '' !== $why ) {
			$e['u'] = $now + ( $known ? (int) $s['soft_minutes'] * MINUTE_IN_SECONDS : (int) $s['lock_days'] * DAY_IN_SECONDS );
			$e['w'] = $why;
			$e['k'] = $known ? 1 : 0;
			/**
			 * An address was paused.
			 *
			 * @param string $ip    The address.
			 * @param int    $until Unix time the pause ends.
			 * @param string $why   Why, in words.
			 */
			do_action( 'doctorx_hardening_address_paused', $ip, (int) $e['u'], $why );
		}
		$r['ips'][ $ip ] = $e;
		self::keep( $r );
	}

	/**
	 * A sign-in that worked: the address's failures are forgotten (a pause stays), and an administrator's address
	 * is remembered for 30 days (it is then only ever paused for a short while).
	 *
	 * @param string  $login Name.
	 * @param WP_User $user  Who.
	 */
	public static function signed_in( $login, $user = null ) {
		$counting = '' === self::lockout_state();
		if ( ! ( $user instanceof WP_User ) || ( ! $counting && ! self::on( 'probe_ban' ) ) ) {
			return;
		}
		$ip = self::key( self::ip() );
		if ( '' === $ip ) {
			return;
		}
		$admin = user_can( $user, 'manage_options' );
		$r     = self::record();
		if ( $counting && isset( $r['ips'][ $ip ] ) && (int) ( $r['ips'][ $ip ]['u'] ?? 0 ) <= time() ) {
			unset( $r['ips'][ $ip ] );
		} elseif ( ! $admin ) {
			return;
		}
		if ( $admin ) {
			$r['known'][ $ip ] = time();
		}
		self::keep( $r );
	}

	/**
	 * One answer for a wrong name and a wrong password, and a "Lost your password?" answer that does not say
	 * whether the account exists. Every other message (a pause, two-step sign-in, an empty field) stays as it is.
	 *
	 * @param WP_Error $errors Messages of the sign-in page.
	 * @return WP_Error
	 */
	public static function one_message( $errors ) {
		if ( ! ( $errors instanceof WP_Error ) ) {
			return $errors;
		}
		$codes = $errors->get_error_codes();
		$out   = new WP_Error();
		$done  = false;
		foreach ( $codes as $code ) {
			if ( in_array( $code, array( 'invalid_username', 'invalid_email', 'incorrect_password' ), true ) ) {
				if ( ! $done ) {
					$out->add( 'drxh_bad_login', __( '<strong>Error:</strong> That name or password is not right.', 'doctorx-hardening' ) );
					$done = true;
				}
				continue;
			}
			if ( 'invalidcombo' === $code ) {
				$out->add( 'drxh_maybe_sent', __( 'If that name or email address belongs to an account here, a link to set a new password is on its way to the account\'s email address.', 'doctorx-hardening' ), 'message' );
				continue;
			}
			foreach ( $errors->get_error_messages( $code ) as $i => $msg ) {
				$out->add( $code, $msg, $errors->get_error_data( $code ) );
			}
		}
		return $out;
	}

	/* ------------------------------------------------------------------ small doors */

	/** With XML-RPC off, also no method that answers without a password (pingbacks, the list of methods). */
	public static function no_xmlrpc_methods( $methods ) {
		return array();
	}

	/**
	 * With XML-RPC off, no X-Pingback header: it names xmlrpc.php, which takes no pingback then.
	 *
	 * @param array $headers Headers WordPress is about to send.
	 * @return array
	 */
	public static function no_pingback_header( $headers ) {
		if ( is_array( $headers ) ) {
			unset( $headers['X-Pingback'] );
		}
		return $headers;
	}

	public static function no_embed_author( $data ) {
		if ( is_array( $data ) ) {
			unset( $data['author_name'], $data['author_url'] );
		}
		return $data;
	}

	/**
	 * Core files carry ?ver=<WordPress version>. The version is replaced by a mark made from it and the site's own
	 * keys: browsers and caches still get a new address when WordPress is updated, and nobody can read the version.
	 *
	 * @param string $src Address of a script or style.
	 * @return string
	 */
	public static function no_core_version( $src ) {
		if ( ! is_string( $src ) || false === strpos( $src, 'ver=' ) ) {
			return $src;
		}
		$v = (string) get_bloginfo( 'version' );
		if ( '' === $v || false === strpos( $src, 'ver=' . $v ) ) {
			return $src;
		}
		$mark = substr( md5( $v . '|' . wp_salt( 'nonce' ) ), 0, 8 );
		return (string) preg_replace( '/([?&]ver=)' . preg_quote( $v, '/' ) . '(?=&|#|$)/', '${1}' . $mark, $src );
	}

	/* ------------------------------------------------------------------ two-step sign-in required */

	/** @return int Unix time from which two-step sign-in is required (0 = no date: from now). */
	public static function require_from() {
		$d = (string) self::settings()['require_from'];
		if ( ! preg_match( '/^\d{4}-\d{2}-\d{2}$/', $d ) ) {
			return 0;
		}
		try {
			return ( new DateTimeImmutable( $d . ' 00:00:00', wp_timezone() ) )->getTimestamp();
		} catch ( Exception $e ) {
			return 0;
		}
	}

	/**
	 * Must this signed-in person still set up two-step sign-in? Only while two-step sign-in is offered here, nobody
	 * has the wp-config way out in place, and the person has one of the chosen roles.
	 *
	 * @param WP_User|null $user Who (the signed-in person when null).
	 * @return bool
	 */
	public static function must_set_up( $user = null ) {
		$user = $user instanceof WP_User ? $user : wp_get_current_user();
		if ( ! $user || ! $user->exists() || ! DoctorX_Hardening::is_on( 'two_step' ) || ! DoctorX_Hardening_Two_Step::available() || DoctorX_Hardening_Two_Step::bypassed() ) {
			return false;
		}
		if ( ! array_intersect( (array) $user->roles, self::settings()['require_roles'] ) ) {
			return false;
		}
		return ! DoctorX_Hardening_Two_Step::is_on( (int) $user->ID );
	}

	/**
	 * From the chosen date: every screen of wp-admin opens the set-up screen first. Never in the way of: setting it
	 * up (the set-up screen, its buttons on admin-post.php), the person's profile, signing out, background calls.
	 */
	public static function require_two_step() {
		global $pagenow;
		// The screen as WordPress itself resolved it (wp-admin/admin.php sets $plugin_page before admin_init).
		$page   = isset( $GLOBALS['plugin_page'] ) && is_string( $GLOBALS['plugin_page'] ) ? sanitize_key( $GLOBALS['plugin_page'] ) : '';
		// Where an admin-post.php request is going, only to let the set-up screen's own buttons through (each checks its
		// own nonce): sanitized as read, nothing is changed or saved here, so there is no nonce to check.
		$action = isset( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( self::sends_to_set_up( (string) $pagenow, $page, $action ) ) {
			wp_safe_redirect( DoctorX_Hardening_Two_Step::url() );
			exit;
		}
	}

	/**
	 * Does this dashboard request go to the set-up screen first? Never for background calls, the set-up screen
	 * itself and its buttons (which post to admin-post.php), the person's profile, or before the date.
	 *
	 * @param string $pagenow The dashboard file asked for.
	 * @param string $page    Its page parameter.
	 * @param string $action  Its action parameter.
	 * @return bool
	 */
	public static function sends_to_set_up( $pagenow, $page, $action ) {
		if ( wp_doing_ajax() || wp_doing_cron() || ! self::must_set_up() || time() < self::require_from() ) {
			return false;
		}
		return ! ( DoctorX_Hardening_Two_Step::SLUG === $page || 'profile.php' === $pagenow || ( 'admin-post.php' === $pagenow && 0 === strpos( $action, 'drxh_2fa_' ) ) );
	}

	/**
	 * Filter login_redirect: somebody who must set up two-step sign-in and signs in to go to the Dashboard lands on the
	 * set-up screen instead, where the note says what is required and by when. Anywhere else they asked to go, they go.
	 *
	 * @param string           $to    Where WordPress sends them.
	 * @param string           $asked Where they asked to go.
	 * @param WP_User|WP_Error $user  Who signed in.
	 * @return string
	 */
	public static function set_up_after_sign_in( $to, $asked, $user ) {
		if ( ! ( $user instanceof WP_User ) || ! $user->exists() || ! self::must_set_up( $user ) ) {
			return $to;
		}
		$dash = untrailingslashit( admin_url() );
		foreach ( array( (string) $asked, (string) $to ) as $where ) {
			$path = '' === $where ? $dash : untrailingslashit( (string) strtok( wp_validate_redirect( $where, $dash ), '?#' ) );
			if ( ! in_array( $path, array( $dash, $dash . '/index.php' ), true ) ) {
				return $to; // A screen of their own choosing (a link they followed, another plugin's choice).
			}
		}
		return add_query_arg( 'page', DoctorX_Hardening_Two_Step::SLUG, admin_url( user_can( $user, 'list_users' ) ? 'users.php' : 'profile.php' ) );
	}

	/** Before the date (and after it): what is required, by when. On this plugin's own screens only, until hidden. */
	public static function require_two_step_notice() {
		if ( ! DoctorX_Hardening_Admin::notice_screen() || ! self::must_set_up() || DoctorX_Hardening_Admin::hidden( 'two_step_required' ) ) {
			return;
		}
		$from = self::require_from();
		$link = '<a href="' . esc_url( DoctorX_Hardening_Two_Step::url() ) . '">' . esc_html__( 'Set it up now', 'doctorx-hardening' ) . '</a>';
		$text = $from > time()
			/* translators: 1: a date, 2: link */
			? sprintf( __( 'Two-step sign-in is required for your account from %1$s. After that date every screen of the dashboard opens the set-up screen first. It takes about two minutes with an authenticator app on your phone. %2$s.', 'doctorx-hardening' ), esc_html( wp_date( (string) get_option( 'date_format' ), $from ) ), $link )
			/* translators: %s: link */
			: sprintf( __( 'Two-step sign-in is required for your account. Until it is set up, every screen of the dashboard opens the set-up screen first. %s.', 'doctorx-hardening' ), $link );
		echo '<div class="notice notice-warning is-dismissible" id="drx-two-step-required"><p>' . wp_kses( $text, array( 'a' => array( 'href' => array() ) ) ) . DoctorX_Hardening_Admin::hide_link( 'two_step_required' ) . '</p></div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- hide_link() escapes its own parts.
	}
}
