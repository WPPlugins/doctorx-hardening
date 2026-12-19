<?php
/**
 * The firewall (0.20.0): its settings, the data folder and the config the request engine reads, the early file
 * (auto_prepend_file) and the must-use loader, the admin cookie, and the work done in the background (names of
 * crawlers, the log kept short, alerts).
 *
 * Requests themselves are judged by firewall/doctorx-firewall.php, which needs no WordPress. WordPress keeps its
 * config in step: a PHP file that returns an array, written to the data folder whenever a setting it holds changes,
 * and checked every five minutes.
 *
 * On a network there is one firewall for every site: its settings are network settings, and the lists it takes from
 * the rest of the plugin (the trusted list, the address settings, the probe bans) are those of the main site.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

if ( ! class_exists( 'DoctorX_Hardening_Firewall_Engine', false ) ) {
	require_once dirname( __DIR__ ) . '/firewall/doctorx-firewall.php';
}

/**
 * The firewall's WordPress side.
 */
final class DoctorX_Hardening_Firewall {

	/** Settings (network settings on a network; loaded with the site's other settings on a single site). */
	const OPTION = 'doctorx_hardening_firewall';

	/** Blocks made by hand: id => kind, value, until (0 forever), why, at, by. */
	const BLOCKS = 'doctorx_hardening_firewall_blocks';

	/** What the background work keeps: the early file's place, alerts sent, addresses of the server. */
	const STATE = 'doctorx_hardening_firewall_state';

	/** The five-minute background work. */
	const TICK = 'doctorx_hardening_firewall_tick';

	/** Its interval. */
	const EVERY = 'doctorx_hardening_five_minutes';

	/** The must-use loader's file name. */
	const MU = 'doctorx-hardening-firewall.php';

	/** The marker around the lines this plugin adds to .user.ini or .htaccess. */
	const MARK = 'DoctorX Hardening Firewall';

	/** The log keeps about this many lines, and none older than LOG_DAYS. */
	const LOG_LINES = 2000;
	const LOG_DAYS  = 14;

	/** The limits, in the order the screen shows them. */
	const LIMITS = array( 'all', 'hum', 'cra', 'h4', 'c4', 'scan' );

	/** The burst alert is sent at most once in this time. */
	const BURST_GAP = 14400;

	/** @var array|null The settings of this request. */
	private static $settings = null;

	/** @var bool The config is written again at the end of this request. */
	private static $dirty = false;

	/** @return array */
	public static function defaults() {
		$limits = array();
		foreach ( self::LIMITS as $k ) {
			$limits[ $k ] = array( 0, 'off' );
		}
		return array(
			'mode'        => 'off',
			'early'       => 0,
			'dir'         => '',
			'secret'      => '',
			'rules_off'   => array(),
			'limits'      => $limits,
			'block_secs'  => DAY_IN_SECONDS,
			'block_fake'  => 0,
			'bad_post'    => 0,
			'banned_urls' => '',
			'allowed404'  => "/favicon.ico\n/apple-touch-icon*.png\n/*@2x.png\n/browserconfig.xml",
			'post_ok'     => '',
			'country_cf'  => 0,
			'shared'      => 0,
			'burst_n'     => 100,
			'burst_secs'  => 600,
			'cc'          => array(),
		);
	}

	/**
	 * The saved settings. On a single site they are read from the options WordPress has already loaded, so a site
	 * where the firewall was never set up pays no query.
	 *
	 * @return array
	 */
	public static function settings() {
		if ( null !== self::$settings ) {
			return self::$settings;
		}
		if ( is_multisite() ) {
			$saved = get_site_option( self::OPTION, array() );
		} else {
			$all   = wp_load_alloptions();
			$saved = isset( $all[ self::OPTION ] ) ? get_option( self::OPTION, array() ) : array();
		}
		self::$settings = self::clean( is_array( $saved ) ? $saved : array() );
		return self::$settings;
	}

	/**
	 * Save some settings. The config follows at the end of the request.
	 *
	 * @param array $s Settings to change.
	 */
	public static function save( array $s ) {
		$old = self::settings();
		$new = self::clean( array_merge( $old, $s ) );
		self::put( self::OPTION, $new, true );
		self::$settings = null;
		self::dirty();
		if ( 'off' !== $old['mode'] && 'off' === $new['mode'] ) {
			$who = wp_get_current_user();
			self::event(
				'firewall_off',
				__( 'The firewall was switched off', 'doctorx-hardening' ),
				array(
					$who && $who->exists()
						/* translators: %s: a user name */
						? sprintf( __( 'Switched off by %s.', 'doctorx-hardening' ), $who->user_login )
						: __( 'Switched off from the command line or by another plugin.', 'doctorx-hardening' ),
					/* translators: %s: the website address */
					sprintf( __( 'Website: %s', 'doctorx-hardening' ), home_url( '/' ) ),
				),
				'high'
			);
		}
	}

	/** Forget what was read in this request. */
	public static function forget() {
		self::$settings = null;
	}

	/**
	 * Settings made safe: known keys, numbers within limits, switches 0 or 1.
	 *
	 * @param array $s Settings.
	 * @return array
	 */
	public static function clean( array $s ) {
		$d = self::defaults();
		$s = array_merge( $d, array_intersect_key( $s, $d ) );
		$s['mode'] = in_array( $s['mode'], array( 'off', 'learning', 'protect' ), true ) ? $s['mode'] : 'off';
		foreach ( array( 'early', 'block_fake', 'bad_post', 'country_cf', 'shared' ) as $k ) {
			$s[ $k ] = empty( $s[ $k ] ) ? 0 : 1;
		}
		$s['dir']    = preg_match( '/^doctorx-firewall-[a-f0-9]{16}$/', (string) $s['dir'] ) ? (string) $s['dir'] : '';
		$s['secret'] = preg_match( '/^[a-f0-9]{64}$/', (string) $s['secret'] ) ? (string) $s['secret'] : '';
		$limits      = array();
		foreach ( self::LIMITS as $k ) {
			$one          = isset( $s['limits'][ $k ] ) && is_array( $s['limits'][ $k ] ) ? array_values( $s['limits'][ $k ] ) : array( 0, 'off' );
			$n            = isset( $one[0] ) ? min( 100000, max( 0, (int) $one[0] ) ) : 0;
			$act          = isset( $one[1] ) && in_array( $one[1], array( 'off', 'throttle', 'block' ), true ) ? $one[1] : 'off';
			$limits[ $k ] = array( $n, 0 === $n ? 'off' : $act );
		}
		$s['limits']     = $limits;
		$s['block_secs'] = min( YEAR_IN_SECONDS, max( MINUTE_IN_SECONDS, (int) $s['block_secs'] ) );
		$s['burst_n']    = min( 100000, max( 1, (int) $s['burst_n'] ) );
		$s['burst_secs'] = min( DAY_IN_SECONDS, max( MINUTE_IN_SECONDS, (int) $s['burst_secs'] ) );
		foreach ( array( 'banned_urls', 'allowed404', 'post_ok' ) as $k ) {
			$s[ $k ] = self::lines_text( (string) $s[ $k ] );
		}
		$off = array();
		foreach ( (array) $s['rules_off'] as $id => $one ) {
			if ( $one && preg_match( '/^[a-z0-9-]{2,60}$/', (string) $id ) ) {
				$off[ (string) $id ] = 1;
			}
		}
		$s['rules_off'] = $off;
		$cc             = array();
		foreach ( (array) $s['cc'] as $code => $until ) {
			if ( preg_match( '/^[A-Z]{2}$/', (string) $code ) ) {
				$cc[ (string) $code ] = (int) $until;
			}
		}
		$s['cc'] = $cc;
		return $s;
	}

	/**
	 * A list written one item a line: trimmed, no empty lines, no doubles, at most 500 lines of 300 characters.
	 *
	 * @param string $text Text.
	 * @return string
	 */
	public static function lines_text( $text ) {
		$out = array();
		foreach ( preg_split( '/[\r\n]+/', (string) $text, -1, PREG_SPLIT_NO_EMPTY ) as $line ) {
			$line = trim( (string) preg_replace( '/[\x00-\x1f\x7f]+/', '', $line ) );
			if ( '' !== $line && strlen( $line ) <= 300 ) {
				$out[ $line ] = true;
			}
		}
		return implode( "\n", array_slice( array_keys( $out ), 0, 500 ) );
	}

	/** @return bool The firewall looks at requests (learning or protect). */
	public static function on() {
		return 'off' !== self::settings()['mode'];
	}

	/* ------------------------------------------------------------------ network or single site */

	/**
	 * Read a firewall option: a network option on a network.
	 *
	 * @param string $name    Option.
	 * @param mixed  $default Default.
	 * @return mixed
	 */
	public static function get( $name, $default = array() ) {
		return is_multisite() ? get_site_option( $name, $default ) : get_option( $name, $default );
	}

	/**
	 * Write a firewall option: a network option on a network.
	 *
	 * @param string $name     Option.
	 * @param mixed  $value    Value.
	 * @param bool   $autoload Loaded with the other settings (single site).
	 */
	public static function put( $name, $value, $autoload = false ) {
		if ( is_multisite() ) {
			update_site_option( $name, $value );
		} else {
			update_option( $name, $value, $autoload );
		}
	}

	/**
	 * Delete a firewall option.
	 *
	 * @param string $name Option.
	 */
	public static function drop_option( $name ) {
		if ( is_multisite() ) {
			delete_site_option( $name );
		} else {
			delete_option( $name );
		}
	}

	/** @return array What the background work keeps. */
	public static function state() {
		$s = self::get( self::STATE, array() );
		return is_array( $s ) ? $s : array();
	}

	/**
	 * Change what the background work keeps (written only when something changed).
	 *
	 * @param array $change Keys to set.
	 */
	public static function set_state( array $change ) {
		$old = self::state();
		$new = array_merge( $old, $change );
		if ( $new !== $old ) {
			self::put( self::STATE, $new, false );
		}
	}

	/* ------------------------------------------------------------------ start */

	public static function init() {
		add_filter( 'cron_schedules', array( __CLASS__, 'every' ) );
		add_action( self::TICK, array( __CLASS__, 'tick' ) );
		add_action( 'init', array( __CLASS__, 'ensure' ) );
		// The config follows every setting it holds.
		foreach ( array( DoctorX_Hardening_Guard::OPTION, DoctorX_Hardening_Guard::CF_RANGES, 'doctorx_hardening_drop', 'doctorx_hardening_drop_data' ) as $o ) {
			add_action( 'add_option_' . $o, array( __CLASS__, 'dirty' ) );
			add_action( 'update_option_' . $o, array( __CLASS__, 'dirty' ) );
			add_action( 'delete_option_' . $o, array( __CLASS__, 'dirty' ) );
		}
		add_action( 'update_option_' . DoctorX_Hardening_Probe_Ban::BANS, array( __CLASS__, 'bans_changed' ), 10, 2 );
		add_action( 'delete_option_' . DoctorX_Hardening_Probe_Ban::BANS, array( __CLASS__, 'dirty' ) );
		add_action( 'doctorx_hardening_drop_updated', array( __CLASS__, 'dirty' ) );
		add_action( 'shutdown', array( __CLASS__, 'write_if_dirty' ) );
		if ( ! self::on() ) {
			return; // Off: no cookie, nothing judged.
		}
		add_action( 'set_logged_in_cookie', array( __CLASS__, 'cookie_signed_in' ), 10, 6 );
		add_action( 'clear_auth_cookie', array( __CLASS__, 'cookie_clear' ) );
		add_action( 'init', array( __CLASS__, 'cookie_check' ), 1 );
		self::run_here();
	}

	/**
	 * When neither the early file nor the must-use loader ran (not installed yet, or the folder could not be
	 * written), the plugin judges the request itself, now, before other plugins start. Then the country check that
	 * needs the city database.
	 */
	public static function run_here() {
		$dir = self::data_dir();
		if ( '' === $dir ) {
			return;
		}
		DoctorX_Hardening_Firewall_Engine::run( $dir . '/config.php', 'plugin' ); // Does nothing when it already ran.
		self::late_country();
	}

	/**
	 * Countries by the city database (when Cloudflare does not name the country): looked up here, as the early file
	 * cannot read the database, and only while a country is blocked.
	 */
	public static function late_country() {
		$s = self::settings();
		if ( empty( $s['cc'] ) ) {
			return;
		}
		$v = DoctorX_Hardening_Firewall_Engine::verdict();
		if ( empty( $v['act'] ) || 'pass' !== $v['act'] || '' !== (string) $v['level'] || 'cf' === self::country_source() ) {
			return; // Nothing judged, already refused or noted, a signed-in editor, or the engine read Cloudflare's country.
		}
		$cc = self::country( (string) $v['ip'] );
		if ( '' !== $cc && isset( $s['cc'][ $cc ] ) && ( 0 === (int) $s['cc'][ $cc ] || (int) $s['cc'][ $cc ] > time() ) ) {
			DoctorX_Hardening_Firewall_Engine::late( 'country', 'Country blocked: ' . $cc, $cc );
		}
	}

	/**
	 * The country of an address in the city database the plugin already has ('' when there is none).
	 *
	 * @param string $ip Address.
	 * @return string
	 */
	public static function country( $ip ) {
		$file = self::city_file();
		if ( '' === $file || '' === (string) $ip ) {
			return '';
		}
		$r  = DoctorX_Hardening_Activity_Geo::mmdb_lookup( $file, (string) $ip );
		$cc = is_array( $r ) && isset( $r['country']['iso_code'] ) && is_string( $r['country']['iso_code'] ) ? strtoupper( $r['country']['iso_code'] ) : '';
		return preg_match( '/^[A-Z]{2}$/', $cc ) ? $cc : '';
	}

	/** @return string The city database: the activity record's own file, else the one Where visitors come from downloaded. */
	public static function city_file() {
		$a = class_exists( 'DoctorX_Hardening_Activity', false ) ? DoctorX_Hardening_Activity::settings() : array();
		if ( isset( $a['geo'], $a['geo_mmdb'] ) && 'mmdb' === $a['geo'] && '' !== (string) $a['geo_mmdb'] && is_file( (string) $a['geo_mmdb'] ) ) {
			return (string) $a['geo_mmdb'];
		}
		return DoctorX_Hardening_Places::path();
	}

	/**
	 * Which source names the country of a visitor.
	 *
	 * @return string cf (Cloudflare's header), mmdb (the city database) or none.
	 */
	public static function country_source() {
		if ( ! empty( self::settings()['country_cf'] ) && DoctorX_Hardening_Guard::behind_cloudflare() ) {
			return 'cf';
		}
		return '' !== self::city_file() ? 'mmdb' : 'none';
	}

	/* ------------------------------------------------------------------ the config */

	/** Write the config again at the end of this request. */
	public static function dirty() {
		self::$dirty = true;
	}

	/**
	 * The probe bans changed: a ban lifted reaches the firewall at once; a new ban waits for the five-minute work
	 * (the probe ban refuses the address in WordPress already, so a burst of bans never rewrites the file each time).
	 *
	 * @param mixed $old Before.
	 * @param mixed $new After.
	 */
	public static function bans_changed( $old, $new ) {
		if ( array_diff_key( is_array( $old ) ? $old : array(), is_array( $new ) ? $new : array() ) ) {
			self::dirty();
		}
	}

	/** At the end of a request that changed a setting the config holds. */
	public static function write_if_dirty() {
		if ( self::$dirty && '' !== self::data_dir() ) {
			self::$dirty = false;
			self::write_config();
		}
	}

	/**
	 * The data folder, '' when there is none yet.
	 *
	 * @return string
	 */
	public static function data_dir() {
		$name = (string) self::settings()['dir'];
		if ( '' === $name ) {
			return '';
		}
		foreach ( self::bases() as $base ) {
			if ( is_dir( $base . '/' . $name ) ) {
				return $base . '/' . $name;
			}
		}
		return '';
	}

	/** @return string[] Where the data folder may be: wp-content, then the main site's uploads. */
	private static function bases() {
		$out = array( untrailingslashit( WP_CONTENT_DIR ) );
		$sw  = is_multisite() && ! is_main_site();
		if ( $sw ) {
			switch_to_blog( get_main_site_id() );
		}
		$up = wp_upload_dir( null, false );
		if ( $sw ) {
			restore_current_blog();
		}
		if ( ! empty( $up['basedir'] ) ) {
			$out[] = untrailingslashit( (string) $up['basedir'] );
		}
		return array_values( array_unique( $out ) );
	}

	/** WordPress's own direct file access (the files are written by PHP on this server). */
	public static function fs() {
		if ( ! class_exists( 'WP_Filesystem_Direct', false ) ) {
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-base.php';
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';
		}
		return new WP_Filesystem_Direct( null );
	}

	/**
	 * Make the data folder and its files when they are missing, and the secret.
	 *
	 * @return string The folder, or '' when no folder could be made.
	 */
	public static function ensure_dir() {
		$s   = self::settings();
		$fs  = self::fs();
		$dir = self::data_dir();
		if ( '' === $s['secret'] ) {
			self::save( array( 'secret' => bin2hex( random_bytes( 32 ) ) ) );
			$s = self::settings();
		}
		if ( '' === $dir ) {
			$name = '' !== $s['dir'] ? $s['dir'] : 'doctorx-firewall-' . bin2hex( random_bytes( 8 ) );
			foreach ( self::bases() as $base ) {
				if ( is_dir( $base ) && $fs->is_writable( $base ) && $fs->mkdir( $base . '/' . $name, 0755 ) ) {
					$dir = $base . '/' . $name;
					break;
				}
			}
			if ( '' === $dir ) {
				return '';
			}
			if ( $name !== $s['dir'] ) {
				self::save( array( 'dir' => $name ) );
			}
		}
		if ( ! is_dir( $dir . '/b' ) ) {
			$fs->mkdir( $dir . '/b', 0755 );
		}
		$files = array(
			'.htaccess'      => "Require all denied\nDeny from all\n",
			'index.php'      => "<?php\n// Silence.\n",
			'b/index.php'    => "<?php\n// Silence.\n",
			'log.php'        => DoctorX_Hardening_Firewall_Engine::HEAD,
			'rdns-queue.php' => DoctorX_Hardening_Firewall_Engine::HEAD,
			'burst.php'      => DoctorX_Hardening_Firewall_Engine::HEAD,
			'rdns.php'       => DoctorX_Hardening_Firewall_Engine::HEAD,
		);
		foreach ( $files as $f => $body ) {
			if ( ! file_exists( $dir . '/' . $f ) ) {
				$fs->put_contents( $dir . '/' . $f, $body, 0644 );
			}
		}
		return $dir;
	}

	/**
	 * Write a PHP file in one step (a new file moved over the old one), so a request never reads half of it.
	 *
	 * @param string $file Path.
	 * @param string $body Contents.
	 * @return bool
	 */
	public static function write_file( $file, $body ) {
		$fs  = self::fs();
		$tmp = $file . '.' . bin2hex( random_bytes( 4 ) ) . '.tmp';
		if ( ! $fs->put_contents( $tmp, $body, 0644 ) ) {
			return false;
		}
		if ( ! $fs->move( $tmp, $file, true ) ) {
			$fs->delete( $tmp );
			return false;
		}
		if ( function_exists( 'opcache_invalidate' ) ) {
			opcache_invalidate( $file, true );
		}
		return true;
	}

	/**
	 * Write the config when it differs from the one on disk.
	 *
	 * @return bool It is on disk and current.
	 */
	public static function write_config() {
		$dir = self::ensure_dir();
		if ( '' === $dir ) {
			return false;
		}
		$c          = self::build();
		$c['data']  = $dir;
		$c['stamp'] = '';
		$c['stamp'] = substr( hash( 'sha256', self::export( $c ) ), 0, 16 );
		$php        = "<?php\n// DoctorX Hardening firewall settings, written by the plugin from its settings. A change made here is overwritten.\nreturn " . self::export( $c ) . ";\n";
		$file       = $dir . '/config.php';
		$ok         = is_file( $file ) && hash_file( 'sha256', $file ) === hash( 'sha256', $php );
		if ( ! $ok ) {
			$ok = self::write_file( $file, $php );
		}
		// The stamp tells PHP on the web server that its cached copy of the config is old (see the engine's load()).
		$stamp = $dir . '/' . DoctorX_Hardening_Firewall_Engine::STAMP;
		$body  = DoctorX_Hardening_Firewall_Engine::HEAD . $c['stamp'] . "\n";
		if ( $ok && ( ! is_file( $stamp ) || (string) self::fs()->get_contents( $stamp ) !== $body ) ) {
			self::write_file( $stamp, $body );
		}
		return $ok;
	}

	/**
	 * The config: what the engine needs from the settings and from the rest of the plugin.
	 *
	 * @param bool $full All of it, also while the firewall is off (checks and the test command).
	 * @return array
	 */
	public static function build( $full = false ) {
		$s = self::settings();
		$c = DoctorX_Hardening_Firewall_Engine::blank();
		$c['mode']   = $s['mode'];
		$c['secret'] = $s['secret'];
		if ( 'off' === $s['mode'] && ! $full ) {
			return $c; // Off: the engine stops at once, so nothing else is written.
		}
		$sw = is_multisite() && ! is_main_site();
		if ( $sw ) {
			switch_to_blog( get_main_site_id() );
		}
		DoctorX_Hardening_Guard::forget();
		$g    = DoctorX_Hardening_Guard::settings();
		$cf   = implode( "\n", DoctorX_Hardening_Guard::cf_ranges() );
		$c['ip'] = array(
			'real_ip'   => ! empty( $g['real_ip'] ),
			'proxy_cf'  => ! empty( $g['proxy_cf'] ),
			'header'    => (string) $g['proxy_header'],
			'proxies'   => (string) $g['proxies'],
			'cf_ranges' => $cf,
		);
		$c['cf']            = DoctorX_Hardening_Guard::behind_cloudflare();
		$c['edges']         = DoctorX_Hardening_Guard::EDGES . "\n" . $cf;
		$c['never']         = DoctorX_Hardening_Guard::trusted_text();
		$c['bans']          = self::bans_now();
		$c['probe']         = array_values( array_map( 'strval', DoctorX_Hardening_Probe_Ban::patterns() ) );
		$c['crawler_words'] = array_values( array_map( 'strval', DoctorX_Hardening_Probe_Ban::crawler_words() ) );
		$drop_on            = class_exists( 'DoctorX_Hardening_Drop_List' ) && DoctorX_Hardening_Drop_List::on(); // Its own switch, on this screen.
		$c['drop_on']       = $drop_on;
		$c['drop']          = $drop_on ? DoctorX_Hardening_Drop_List::data() : array();
		if ( $sw ) {
			restore_current_blog();
		}
		DoctorX_Hardening_Guard::forget();
		$state             = self::state();
		$c['server']       = isset( $state['server'] ) ? implode( "\n", (array) $state['server'] ) : '';
		$c['admin_cookie'] = self::cookie_name();
		$c['logged_in']    = defined( 'LOGGED_IN_COOKIE' ) ? LOGGED_IN_COOKIE : '';
		$c['rules_off']    = $s['rules_off'];
		$c['crawlers']     = array(); // Crawlers are checked by their host names.
		$c['limits']       = $s['limits'];
		$c['block_secs']   = (int) $s['block_secs'];
		$c['block_fake']   = ! empty( $s['block_fake'] );
		$c['bad_post']     = ! empty( $s['bad_post'] );
		$c['banned_urls']  = self::patterns( $s['banned_urls'] );
		$c['allowed404']   = self::patterns( $s['allowed404'] );
		$c['post_ok']      = self::patterns( $s['post_ok'] );
		$c['blocks']       = self::compiled_blocks();
		$c['country_src']  = 'cf' === self::country_source() ? 'cf' : 'mmdb';
		$c['burst']        = array( (int) $s['burst_n'], (int) $s['burst_secs'] );
		/**
		 * The firewall's config before it is written (tests, or a host that needs to change one value).
		 *
		 * @param array $c Config.
		 */
		return (array) apply_filters( 'doctorx_hardening_firewall_config', $c ) + DoctorX_Hardening_Firewall_Engine::blank();
	}

	/**
	 * The probe bans in force, without the addresses an administrator signed in from (as the probe ban itself spares
	 * them), keyed as the engine keys addresses.
	 *
	 * @return array key => until.
	 */
	private static function bans_now() {
		if ( defined( 'DOCTORX_HARDENING_NO_PROBE_BAN' ) && DOCTORX_HARDENING_NO_PROBE_BAN ) {
			return array();
		}
		$out = array();
		foreach ( DoctorX_Hardening_Probe_Ban::current() as $key => $b ) {
			if ( ! DoctorX_Hardening_Guard::is_known( (string) $key ) && ! DoctorX_Hardening_Guard::never_paused( (string) $key ) ) {
				$out[ (string) $key ] = (int) $b['until'];
			}
		}
		return $out;
	}

	/**
	 * A list of paths written with * as "anything" made into patterns for the whole path (letters in any case).
	 *
	 * @param string $text One path a line.
	 * @return string[]
	 */
	public static function patterns( $text ) {
		$out = array();
		foreach ( preg_split( '/[\r\n]+/', (string) $text, -1, PREG_SPLIT_NO_EMPTY ) as $line ) {
			$line = trim( $line );
			if ( '' !== $line ) {
				$out[] = '#^' . str_replace( '\*', '.*', preg_quote( $line, '#' ) ) . '$#i';
			}
		}
		return $out;
	}

	/**
	 * A pattern for a browser name, a referring page or a host name: with * it must match the whole text, without * it
	 * may be anywhere in it. Letters in any case.
	 *
	 * @param string $text Pattern as written.
	 * @return string
	 */
	public static function text_pattern( $text ) {
		$text = trim( (string) $text );
		if ( false === strpos( $text, '*' ) ) {
			return '#' . preg_quote( $text, '#' ) . '#i';
		}
		return '#^' . str_replace( '\*', '.*', preg_quote( $text, '#' ) ) . '$#i';
	}

	/**
	 * Write a value as PHP code (arrays, text, numbers, true and false).
	 *
	 * @param mixed  $v   Value.
	 * @param string $pad Indent.
	 * @return string
	 */
	public static function export( $v, $pad = '' ) {
		if ( is_array( $v ) ) {
			if ( ! $v ) {
				return 'array()';
			}
			$list   = array_keys( $v ) === range( 0, count( $v ) - 1 );
			$simple = $list && count( array_filter( $v, 'is_scalar' ) ) === count( $v );
			if ( $simple ) {
				return 'array(' . implode( ',', array_map( array( __CLASS__, 'export' ), $v ) ) . ')';
			}
			$in  = $pad . "\t";
			$out = "array(\n";
			foreach ( $v as $k => $x ) {
				$out .= $in . ( $list ? '' : self::export( $k ) . ' => ' ) . self::export( $x, $in ) . ",\n";
			}
			return $out . $pad . ')';
		}
		if ( is_bool( $v ) ) {
			return $v ? 'true' : 'false';
		}
		if ( is_int( $v ) ) {
			return (string) $v;
		}
		if ( null === $v ) {
			return 'null';
		}
		return "'" . str_replace( array( '\\', "'" ), array( '\\\\', "\\'" ), (string) $v ) . "'";
	}

	/* ------------------------------------------------------------------ blocks made by hand */

	/** @return array id => kind, value, until, why, at, by. */
	public static function blocks() {
		$b = self::get( self::BLOCKS, array() );
		return is_array( $b ) ? $b : array();
	}

	/**
	 * Read an address, a range written as 1.2.3.0/24, or a range written as 1.2.3.4-1.2.3.9.
	 *
	 * @param string $text Text.
	 * @return array|null array( first, last ) in hexadecimal, or null.
	 */
	public static function range( $text ) {
		$text = trim( (string) $text );
		if ( false !== strpos( $text, '-' ) ) {
			$p  = array_map( 'trim', explode( '-', $text, 2 ) );
			$lo = DoctorX_Hardening_Firewall_Engine::plain( $p[0] );
			$hi = DoctorX_Hardening_Firewall_Engine::plain( $p[1] );
			if ( '' === $lo || '' === $hi ) {
				return null;
			}
			$a = bin2hex( (string) inet_pton( $lo ) );
			$b = bin2hex( (string) inet_pton( $hi ) );
			return strlen( $a ) === strlen( $b ) && strcmp( $a, $b ) <= 0 ? array( $a, $b ) : null;
		}
		$p   = explode( '/', $text, 2 );
		$one = DoctorX_Hardening_Firewall_Engine::plain( $p[0] );
		if ( '' === $one ) {
			return null;
		}
		$bin  = (string) inet_pton( $one );
		$max  = strlen( $bin ) * 8;
		$bits = $max;
		if ( isset( $p[1] ) ) {
			if ( ! ctype_digit( $p[1] ) ) {
				return null;
			}
			$bits = (int) $p[1] - ( 4 === strlen( $bin ) && false !== strpos( $p[0], ':' ) ? 96 : 0 );
			if ( $bits < 0 || $bits > $max ) {
				return null;
			}
		}
		$lo = DoctorX_Hardening_Firewall_Engine::mask( $bin, $bits );
		$hi = '';
		$n  = strlen( $bin );
		for ( $i = 0; $i < $n; $i++ ) {
			$keep = max( 0, min( 8, $bits - 8 * $i ) );
			$hi  .= chr( ord( $lo[ $i ] ) | ( ~( 0xFF << ( 8 - $keep ) ) & 0xFF ) );
		}
		return array( bin2hex( $lo ), bin2hex( $hi ) );
	}

	/**
	 * Add a block.
	 *
	 * @param string $kind  ip, country, ua, ref or host.
	 * @param string $value Address or range, country code, or pattern.
	 * @param int    $secs  For how long (0: until removed).
	 * @param string $why   Reason.
	 * @return true|WP_Error
	 */
	public static function block( $kind, $value, $secs = 0, $why = '' ) {
		$kind  = (string) $kind;
		$value = trim( (string) $value );
		$why   = mb_substr( sanitize_text_field( (string) $why ), 0, 200 );
		if ( 'ip' === $kind ) {
			$r = self::range( $value );
			if ( null === $r ) {
				return new WP_Error( 'drxh_fw_block', __( 'That is not an address or a range. Write 203.0.113.7, 203.0.113.0/24 or 203.0.113.1-203.0.113.9.', 'doctorx-hardening' ) );
			}
			if ( false === strpos( $value, '/' ) && false === strpos( $value, '-' ) && self::never_blocked( $value ) ) {
				return new WP_Error( 'drxh_fw_block', __( 'That address is never blocked: it is on the trusted list, it is a private or local address, or it is this server.', 'doctorx-hardening' ) );
			}
		} elseif ( 'country' === $kind ) {
			$value = strtoupper( $value );
			if ( ! preg_match( '/^[A-Z]{2}$/', $value ) ) {
				return new WP_Error( 'drxh_fw_block', __( 'Write a country as its two-letter code, such as CA or FR.', 'doctorx-hardening' ) );
			}
		} elseif ( in_array( $kind, array( 'ua', 'ref', 'host' ), true ) ) {
			$value = (string) preg_replace( '/[\x00-\x1f\x7f]+/', '', $value );
			if ( '' === $value || strlen( $value ) > 300 || '' === trim( $value, '*' ) ) {
				return new WP_Error( 'drxh_fw_block', __( 'Write a pattern of up to 300 characters, with * for "anything". A pattern of only * would block everybody.', 'doctorx-hardening' ) );
			}
		} else {
			return new WP_Error( 'drxh_fw_block', __( 'Unknown kind of block.', 'doctorx-hardening' ) );
		}
		$mine = self::covers_me( $kind, $value );
		if ( '' !== $mine ) {
			/* translators: %s: an address or a country code */
			return new WP_Error( 'drxh_fw_block', sprintf( __( 'That would block you too (%s). Put your address on the trusted list first (Sign-in and server tab), or block a smaller range.', 'doctorx-hardening' ), $mine ) );
		}
		$all = self::blocks();
		$id  = substr( hash( 'sha256', $kind . '|' . strtolower( $value ) ), 0, 16 );
		$who = wp_get_current_user();

		$all[ $id ] = array(
			'kind'  => $kind,
			'value' => $value,
			'until' => $secs > 0 ? time() + (int) $secs : 0,
			'why'   => $why,
			'at'    => time(),
			'by'    => $who && $who->exists() ? $who->user_login : ( defined( 'WP_CLI' ) && WP_CLI ? 'WP-CLI' : '' ),
		);
		self::put( self::BLOCKS, $all, false );
		self::sync_countries();
		self::dirty();
		return true;
	}

	/**
	 * Remove a block made by hand.
	 *
	 * @param string $id Its id.
	 * @return bool
	 */
	public static function unblock_id( $id ) {
		$all = self::blocks();
		if ( ! isset( $all[ $id ] ) ) {
			return false;
		}
		unset( $all[ $id ] );
		if ( $all ) {
			self::put( self::BLOCKS, $all, false );
		} else {
			self::drop_option( self::BLOCKS );
		}
		self::sync_countries();
		self::dirty();
		return true;
	}

	/**
	 * Lift every block of one address: its own block by hand, the firewall's automatic block, and its probe ban.
	 *
	 * @param string $ip Address.
	 * @return array lifted (number), ranges (blocks by hand of a range that holds it, left in place).
	 */
	public static function unblock_address( $ip ) {
		$ip  = DoctorX_Hardening_Firewall_Engine::plain( $ip );
		$out = array(
			'lifted' => 0,
			'ranges' => array(),
		);
		if ( '' === $ip ) {
			return $out;
		}
		$hex = bin2hex( (string) inet_pton( $ip ) );
		foreach ( self::blocks() as $id => $b ) {
			if ( 'ip' !== $b['kind'] ) {
				continue;
			}
			$r = self::range( $b['value'] );
			if ( null === $r || strlen( $r[0] ) !== strlen( $hex ) || strcmp( $hex, $r[0] ) < 0 || strcmp( $hex, $r[1] ) > 0 ) {
				continue;
			}
			if ( $r[0] === $r[1] ) {
				self::unblock_id( $id );
				++$out['lifted'];
			} else {
				$out['ranges'][] = (string) $b['value'];
			}
		}
		$dir = self::data_dir();
		if ( '' !== $dir ) {
			$c = array( 'data' => $dir ) + DoctorX_Hardening_Firewall_Engine::blank();
			if ( DoctorX_Hardening_Firewall_Engine::unblock_auto( $c, DoctorX_Hardening_Firewall_Engine::key( $ip ) ) ) {
				++$out['lifted'];
			}
		}
		$sw = is_multisite() && ! is_main_site();
		if ( $sw ) {
			switch_to_blog( get_main_site_id() );
		}
		$out['lifted'] += DoctorX_Hardening_Probe_Ban::lift( $ip );
		if ( $sw ) {
			restore_current_blog();
		}
		return $out;
	}

	/**
	 * Put an address on the trusted list (the sign-in guard's list, which the firewall never blocks either).
	 *
	 * @param string $ip Address.
	 * @return bool Added (false when it is no address or already there).
	 */
	public static function trust( $ip ) {
		$ip = DoctorX_Hardening_Firewall_Engine::plain( $ip );
		if ( '' === $ip ) {
			return false;
		}
		$sw = is_multisite() && ! is_main_site();
		if ( $sw ) {
			switch_to_blog( get_main_site_id() );
		}
		DoctorX_Hardening_Guard::forget();
		$text = (string) DoctorX_Hardening_Guard::settings()['trusted'];
		$add  = ! DoctorX_Hardening_Guard::in_list( $ip, $text );
		if ( $add ) {
			DoctorX_Hardening_Guard::save( array( 'trusted' => trim( $text . "\n" . $ip ) ) );
		}
		if ( $sw ) {
			restore_current_blog();
		}
		DoctorX_Hardening_Guard::forget();
		self::dirty();
		return $add;
	}

	/**
	 * Is an address one the firewall never blocks (only notes)?
	 *
	 * @param string $ip Address.
	 * @return bool
	 */
	public static function never_blocked( $ip ) {
		$c = self::build( true );
		return DoctorX_Hardening_Firewall_Engine::never( (string) $ip, $c );
	}

	/**
	 * Would a new address, range or country block shut out the person making it? Only asked on a web request that is
	 * not background work; a trusted or private address is never blocked anyway.
	 *
	 * @param string $kind  ip or country.
	 * @param string $value The address, range or country code.
	 * @return string Their address or country when it would, else ''.
	 */
	private static function covers_me( $kind, $value ) {
		if ( in_array( PHP_SAPI, array( 'cli', 'phpdbg' ), true ) || wp_doing_cron() || ! in_array( $kind, array( 'ip', 'country' ), true ) ) {
			return '';
		}
		$me = DoctorX_Hardening_Firewall_Engine::plain( (string) DoctorX_Hardening_Guard::ip() );
		if ( '' === $me || self::never_blocked( $me ) ) {
			return '';
		}
		if ( 'ip' === $kind ) {
			$r = self::range( $value );
			$b = bin2hex( (string) inet_pton( $me ) );
			return null !== $r && strlen( $b ) === strlen( $r[0] ) && strcmp( $r[0], $b ) <= 0 && strcmp( $b, $r[1] ) <= 0 ? $me : '';
		}
		$cc = isset( $_SERVER['HTTP_CF_IPCOUNTRY'] ) ? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_IPCOUNTRY'] ) ) ) : '';
		if ( ! preg_match( '/^[A-Z]{2}$/', $cc ) ) {
			$cc = self::country( $me );
		}
		return '' !== $cc && $cc === $value ? $cc : '';
	}

	/** The blocked countries kept with the settings, for the check by the city database on each request. */
	private static function sync_countries() {
		$cc = array();
		foreach ( self::blocks() as $b ) {
			if ( 'country' === $b['kind'] && ( 0 === (int) $b['until'] || (int) $b['until'] > time() ) ) {
				$cc[ (string) $b['value'] ] = (int) $b['until'];
			}
		}
		if ( self::settings()['cc'] !== $cc ) {
			self::save( array( 'cc' => $cc ) );
		}
	}

	/**
	 * The blocks by hand as the engine reads them: in force only.
	 *
	 * @return array
	 */
	public static function compiled_blocks() {
		$out = array();
		$now = time();
		foreach ( self::blocks() as $b ) {
			$until = (int) $b['until'];
			if ( 0 !== $until && $until <= $now ) {
				continue;
			}
			$why = (string) $b['why'];
			switch ( $b['kind'] ) {
				case 'ip':
					$r = self::range( $b['value'] );
					if ( null !== $r ) {
						$out['ip'][] = array( $r[0], $r[1], $until, $why );
					}
					break;
				case 'country':
					$out['country'][ (string) $b['value'] ] = $until;
					break;
				case 'ua':
				case 'ref':
				case 'host':
					$out[ $b['kind'] ][] = array( self::text_pattern( $b['value'] ), '', $until, $why );
					break;
			}
		}
		return $out;
	}

	/* ------------------------------------------------------------------ the early file and the must-use loader */

	/** @return string The early file (in the data folder). */
	public static function boot_file() {
		$dir = self::data_dir();
		return '' === $dir ? '' : $dir . '/boot.php';
	}

	/** @return string The must-use loader. */
	public static function mu_file() {
		return untrailingslashit( WPMU_PLUGIN_DIR ) . '/' . self::MU;
	}

	/** @return string The engine (in the plugin). */
	public static function engine_file() {
		return dirname( __DIR__ ) . '/firewall/doctorx-firewall.php';
	}

	/**
	 * The early file: it runs the engine, then the file PHP ran before this one was put in its place.
	 *
	 * @param string $prev The earlier auto_prepend_file ('' none).
	 * @param bool   $run  Run the engine (false: only the earlier file; after the plugin is switched off).
	 * @return string
	 */
	public static function boot_code( $prev, $run = true ) {
		$dir  = self::data_dir();
		$code = "<?php\n";
		$code .= "/*\n * DoctorX Hardening firewall, the early file. PHP runs it before WordPress (auto_prepend_file).\n";
		$code .= " * Written by the plugin. Settings, Hardening, Firewall removes it from the PHP settings, or the command:\n";
		$code .= " * wp doctorx-hardening firewall remove-early\n */\n";
		$code .= '// drx-was: ' . str_replace( array( "\r", "\n", '*/' ), '', (string) $prev ) . "\n";
		if ( $run ) {
			$code .= 'try {' . "\n";
			$code .= "\t" . '$drxh_fw_engine = ' . self::export( self::engine_file() ) . ";\n";
			$code .= "\t" . '$drxh_fw_config = ' . self::export( $dir . '/config.php' ) . ";\n";
			$code .= "\t" . 'if ( is_file( $drxh_fw_engine ) && is_file( $drxh_fw_config ) ) {' . "\n";
			$code .= "\t\t" . 'if ( ! class_exists( \'DoctorX_Hardening_Firewall_Engine\', false ) ) {' . "\n";
			$code .= "\t\t\t" . 'if ( ! defined( \'DOCTORX_HARDENING_FW_EARLY\' ) ) {' . "\n";
			$code .= "\t\t\t\t" . 'define( \'DOCTORX_HARDENING_FW_EARLY\', true );' . "\n";
			$code .= "\t\t\t}\n";
			$code .= "\t\t\t" . 'include_once $drxh_fw_engine;' . "\n";
			$code .= "\t\t}\n";
			$code .= "\t\t" . 'if ( class_exists( \'DoctorX_Hardening_Firewall_Engine\', false ) ) {' . "\n";
			// The upload list goes to the engine only for the name each file was sent with and its temporary path, to look at in memory. Nothing of it is stored or sent.
			$code .= "\t\t\t" . 'DoctorX_Hardening_Firewall_Engine::run( $drxh_fw_config, \'early\', isset( $_FILES ) ? $_FILES : null );' . "\n";
			$code .= "\t\t}\n";
			$code .= "\t}\n";
			$code .= '} catch ( Throwable $drxh_fw_e ) {' . "\n";
			$code .= "\t" . '// The firewall fails open: the request goes on.' . "\n";
			$code .= "}\n";
			$code .= 'unset( $drxh_fw_engine, $drxh_fw_config );' . "\n";
		} else {
			$code .= "// The firewall is switched off: this file now does nothing more than run the file named above.\n";
		}
		if ( '' !== (string) $prev ) {
			$code .= 'if ( is_file( ' . self::export( (string) $prev ) . ' ) ) {' . "\n";
			$code .= "\t" . 'include_once ' . self::export( (string) $prev ) . ";\n";
			$code .= "}\n";
		}
		return $code;
	}

	/**
	 * The earlier file an early file names on its "drx-was" line.
	 *
	 * @param string $code The early file's code.
	 * @return string The path ('' none).
	 */
	public static function boot_was( $code ) {
		return preg_match( '~^// drx-was: (.*)$~m', (string) $code, $m ) ? trim( $m[1] ) : '';
	}

	/** @return string The must-use loader: the engine, only while the plugin is active. */
	public static function mu_code() {
		$base = plugin_basename( dirname( __DIR__ ) . '/doctorx-hardening.php' );
		$code = "<?php\n";
		$code .= "/**\n * Plugin Name: DoctorX Hardening Firewall Loader\n";
		$code .= " * Description: Runs the DoctorX Hardening firewall before other plugins start. Written by DoctorX Hardening. It does nothing when that plugin is not active.\n";
		$code .= " * Author: DoctorX\n * Author URI: https://www.doctorx.ca/\n */\n\n";
		$code .= "defined( 'ABSPATH' ) || exit;\n\n";
		$code .= '$drxh_fw_plugin = ' . self::export( $base ) . ";\n";
		$code .= '$drxh_fw_engine = ' . self::export( self::engine_file() ) . ";\n";
		$code .= '$drxh_fw_config = ' . self::export( self::data_dir() . '/config.php' ) . ";\n";
		$code .= '$drxh_fw_on     = in_array( $drxh_fw_plugin, (array) get_option( \'active_plugins\', array() ), true );' . "\n";
		$code .= 'if ( ! $drxh_fw_on && is_multisite() ) {' . "\n";
		$code .= "\t" . '$drxh_fw_on = array_key_exists( $drxh_fw_plugin, (array) get_site_option( \'active_sitewide_plugins\', array() ) );' . "\n";
		$code .= "}\n";
		$code .= 'if ( $drxh_fw_on && is_file( $drxh_fw_engine ) && is_file( $drxh_fw_config ) ) {' . "\n";
		$code .= "\t" . 'try {' . "\n";
		$code .= "\t\t" . 'if ( ! class_exists( \'DoctorX_Hardening_Firewall_Engine\', false ) ) {' . "\n";
		$code .= "\t\t\t" . 'include_once $drxh_fw_engine;' . "\n";
		$code .= "\t\t}\n";
		// The upload list goes to the engine only for the name each file was sent with and its temporary path, to look at in memory. Nothing of it is stored or sent.
		$code .= "\t\t" . 'DoctorX_Hardening_Firewall_Engine::run( $drxh_fw_config, \'mu\', isset( $_FILES ) ? $_FILES : null );' . "\n";
		$code .= "\t" . '} catch ( Throwable $drxh_fw_e ) {' . "\n";
		$code .= "\t\t" . '// The firewall fails open: the request goes on.' . "\n";
		$code .= "\t}\n";
		$code .= "}\n";
		$code .= 'unset( $drxh_fw_plugin, $drxh_fw_engine, $drxh_fw_config, $drxh_fw_on );' . "\n";
		return $code;
	}

	/**
	 * Set up the firewall's files: the data folder, the config and the must-use loader (and the early file when it
	 * was asked for). Called when the firewall is switched on and by the five-minute work.
	 *
	 * @return bool The config is on disk.
	 */
	public static function install() {
		if ( ! self::write_config() ) {
			return false;
		}
		$mu = self::mu_file();
		$fs = self::fs();
		if ( ! is_dir( WPMU_PLUGIN_DIR ) ) {
			$fs->mkdir( WPMU_PLUGIN_DIR, 0755 );
		}
		$code = self::mu_code();
		if ( is_dir( WPMU_PLUGIN_DIR ) && ( ! is_file( $mu ) || (string) $fs->get_contents( $mu ) !== $code ) ) {
			self::write_file( $mu, $code );
		}
		$st = self::state();
		if ( ! empty( self::settings()['early'] ) && ! empty( $st['early']['kind'] ) && 'manual' !== $st['early']['kind'] ) {
			$boot = self::boot_file();
			$want = self::boot_code( isset( $st['early']['prev'] ) ? (string) $st['early']['prev'] : '' );
			if ( ! is_file( $boot ) || (string) $fs->get_contents( $boot ) !== $want ) {
				self::write_file( $boot, $want );
			}
		}
		return true;
	}

	/**
	 * How PHP runs on this server, as seen on a web request (the command line cannot see it).
	 *
	 * @return string apache2handler, fpm-fcgi, cgi-fcgi, litespeed, or '' when no web request was seen yet.
	 */
	public static function server_api() {
		if ( ! in_array( PHP_SAPI, array( 'cli', 'phpdbg' ), true ) ) {
			return PHP_SAPI;
		}
		$st = self::state();
		return isset( $st['sapi'] ) ? (string) $st['sapi'] : '';
	}

	/**
	 * Where the early line goes: .htaccess for PHP inside Apache (mod_php) and LiteSpeed, .user.ini for PHP-FPM and CGI.
	 *
	 * @return array kind (htaccess or user_ini), file.
	 */
	public static function early_target() {
		if ( ! function_exists( 'get_home_path' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		$home = untrailingslashit( get_home_path() );
		$api  = self::server_api();
		if ( in_array( $api, array( 'apache2handler', 'litespeed' ), true ) ) {
			return array(
				'kind' => 'htaccess',
				'file' => $home . '/.htaccess',
			);
		}
		return array(
			'kind' => 'user_ini',
			'file' => $home . '/' . ( '' !== (string) ini_get( 'user_ini.filename' ) ? basename( (string) ini_get( 'user_ini.filename' ) ) : '.user.ini' ),
		);
	}

	/**
	 * The lines for the PHP settings.
	 *
	 * @param string $kind htaccess or user_ini.
	 * @param string $boot The early file.
	 * @return string
	 */
	public static function early_lines( $kind, $boot ) {
		if ( 'htaccess' === $kind ) {
			$q = '"' . str_replace( '"', '', $boot ) . '"';
			return "# BEGIN " . self::MARK . "\n<IfModule LiteSpeed>\nphp_value auto_prepend_file " . $q . "\n</IfModule>\n<IfModule lsapi_module>\nphp_value auto_prepend_file " . $q . "\n</IfModule>\n<IfModule mod_php.c>\nphp_value auto_prepend_file " . $q . "\n</IfModule>\n<IfModule mod_php7.c>\nphp_value auto_prepend_file " . $q . "\n</IfModule>\n<IfModule mod_php5.c>\nphp_value auto_prepend_file " . $q . "\n</IfModule>\n# END " . self::MARK . "\n";
		}
		return '; BEGIN ' . self::MARK . "\nauto_prepend_file = '" . str_replace( "'", '', $boot ) . "'\n; END " . self::MARK . "\n";
	}

	/**
	 * A file with this plugin's lines taken out.
	 *
	 * @param string $text File contents.
	 * @return string
	 */
	public static function without_ours( $text ) {
		return (string) preg_replace( '/^[#;] BEGIN ' . preg_quote( self::MARK, '/' ) . '\R.*?^[#;] END ' . preg_quote( self::MARK, '/' ) . '\R?/ms', '', (string) $text );
	}

	/**
	 * The auto_prepend_file in force before ours: the last one named in the file outside our lines, else the one PHP
	 * runs with now (on a web request).
	 *
	 * @param string $text The file's contents.
	 * @return string
	 */
	public static function earlier_prepend( $text ) {
		$prev = '';
		if ( preg_match_all( '/^\s*(?:php_value\s+)?auto_prepend_file\s*=?\s*["\']?([^"\'\r\n]*)["\']?\s*$/mi', self::without_ours( $text ), $m ) ) {
			$prev = trim( (string) end( $m[1] ) );
		}
		if ( '' === $prev && ! in_array( PHP_SAPI, array( 'cli', 'phpdbg' ), true ) ) {
			$prev = (string) ini_get( 'auto_prepend_file' );
		}
		$boot = self::boot_file();
		if ( '' !== $prev && ( 'boot.php' === basename( $prev ) && false !== strpos( $prev, 'doctorx-firewall-' ) || ( '' !== $boot && realpath( $prev ) === realpath( $boot ) ) ) ) {
			return ''; // Our own.
		}
		return $prev;
	}

	/**
	 * Put the firewall before WordPress: write the early file and name it in .user.ini or .htaccess (a copy of the
	 * file is kept first). When the file cannot be written, the lines to add by hand are given.
	 *
	 * @return array ok (bool), msg, manual (lines to add by hand, or '').
	 */
	public static function install_early() {
		if ( ! self::write_config() ) {
			return array(
				'ok'     => false,
				'msg'    => __( 'The firewall data folder could not be made in wp-content or in uploads.', 'doctorx-hardening' ),
				'manual' => '',
			);
		}
		$fs     = self::fs();
		$t      = self::early_target();
		$boot   = self::boot_file();
		$text   = is_file( $t['file'] ) ? (string) $fs->get_contents( $t['file'] ) : '';
		$prev   = self::earlier_prepend( $text );
		$manual = self::manual_lines( $boot );
		if ( '' === $prev && self::without_ours( $text ) !== $text && '' !== $boot && is_file( $boot ) ) {
			// Put in again while ours is in force: PHP now names our file, so the earlier one (from the server's own
			// settings) is only known from the early file's "drx-was" line. It stays chained.
			$prev = self::boot_was( (string) $fs->get_contents( $boot ) );
		}
		self::save( array( 'early' => 1 ) );
		if ( ! self::write_file( $boot, self::boot_code( $prev ) ) ) {
			return array(
				'ok'     => false,
				'msg'    => __( 'The early file could not be written.', 'doctorx-hardening' ),
				'manual' => '',
			);
		}
		$early = array(
			'kind'   => 'manual',
			'file'   => $t['file'],
			'prev'   => $prev,
			'at'     => time(),
			'backup' => '',
		);
		$can   = is_file( $t['file'] ) ? $fs->is_writable( $t['file'] ) : $fs->is_writable( dirname( $t['file'] ) );
		if ( ! $can ) {
			self::set_state( array( 'early' => $early ) );
			return array(
				'ok'     => false,
				'msg'    => __( 'The PHP settings file could not be written. Add the lines below by hand.', 'doctorx-hardening' ),
				'manual' => $manual,
			);
		}
		if ( '' !== $text ) {
			$early['backup'] = self::keep_copy( $t['file'], $text );
		}
		$new = rtrim( self::without_ours( $text ) );
		$new = ( '' !== $new ? $new . "\n\n" : '' ) . self::early_lines( $t['kind'], $boot );
		if ( ! self::put_settings( $t['file'], $new ) || false === strpos( (string) $fs->get_contents( $t['file'] ), self::early_lines( $t['kind'], $boot ) ) ) {
			self::set_state( array( 'early' => $early ) );
			return array(
				'ok'     => false,
				'msg'    => __( 'The PHP settings file could not be written. Add the lines below by hand.', 'doctorx-hardening' ),
				'manual' => $manual,
			);
		}
		$early['kind'] = $t['kind'];
		self::set_state(
			array(
				'early'  => $early,
				'parked' => 0,
			)
		);
		return array(
			'ok'     => true,
			'msg'    => 'user_ini' === $t['kind']
				/* translators: %s: a file path */
				? sprintf( __( 'The firewall now runs before WordPress. It was named in %s. PHP reads that file again within five minutes.', 'doctorx-hardening' ), $t['file'] )
				/* translators: %s: a file path */
				: sprintf( __( 'The firewall now runs before WordPress. It was named in %s.', 'doctorx-hardening' ), $t['file'] ),
			'manual' => '',
		);
	}

	/**
	 * Write a PHP settings file (.htaccess or .user.ini) whole or not at all: a new file moved over the old one, so a
	 * full disk never leaves half a file (half an .htaccess stops every page). Where the folder refuses a new file
	 * but the file itself may be written, it is written in place and the old text put back if that fails.
	 *
	 * @param string $file The file.
	 * @param string $text The new contents.
	 * @return bool The file holds the new contents.
	 */
	public static function put_settings( $file, $text ) {
		$fs  = self::fs();
		$old = is_file( $file ) ? (string) $fs->get_contents( $file ) : null;
		if ( self::write_file( $file, $text ) && (string) $fs->get_contents( $file ) === $text ) {
			return true;
		}
		if ( $fs->put_contents( $file, $text, 0644 ) && (string) $fs->get_contents( $file ) === $text ) {
			return true;
		}
		if ( null !== $old ) {
			$fs->put_contents( $file, $old, 0644 );
		}
		return false;
	}

	/**
	 * Keep a copy of a settings file before it is changed, in the firewall's private folder. Its first line keeps it
	 * from being read over the web; the file as it was starts on the second line.
	 *
	 * @param string $file The file.
	 * @param string $text Its contents.
	 * @return string The copy ('' when it could not be written).
	 */
	public static function keep_copy( $file, $text ) {
		// No data folder (taken away by hand): no copy, rather than one written at the top of the disk.
		$dir = self::data_dir();
		if ( '' === $dir ) {
			return '';
		}
		// Two changes in the same second (switched on, then the plugin switched off) must not overwrite the first copy.
		$base = $dir . '/was-' . ltrim( basename( $file ), '.' ) . '-' . gmdate( 'Ymd-His' );
		$copy = $base . '.php';
		for ( $i = 2; file_exists( $copy ) && $i < 100; $i++ ) {
			$copy = $base . '-' . $i . '.php';
		}
		return self::fs()->put_contents( $copy, DoctorX_Hardening_Firewall_Engine::HEAD . $text, 0600 ) ? $copy : '';
	}

	/**
	 * The lines for nginx or a host's control panel.
	 *
	 * @param string $boot The early file.
	 * @return string
	 */
	public static function manual_lines( $boot ) {
		return "nginx (in the server's PHP location):\nfastcgi_param PHP_VALUE \"auto_prepend_file=" . $boot . "\";\n\nphp.ini, or the PHP settings of your host's control panel:\nauto_prepend_file = " . $boot . "\n";
	}

	/**
	 * Take the firewall out of the PHP settings (a copy of the file is kept first). The early line that was there
	 * before ours applies again. The firewall goes on inside WordPress while it is switched on.
	 *
	 * @param bool $parked Taken out because the plugin is switched off (it comes back when it is switched on).
	 * @return array ok (bool), msg.
	 */
	public static function remove_early( $parked = false ) {
		$st    = self::state();
		$early = isset( $st['early'] ) && is_array( $st['early'] ) ? $st['early'] : array();
		$fs    = self::fs();
		$ok    = true;
		$msg   = __( 'The firewall no longer runs before WordPress. It goes on inside WordPress while it is switched on.', 'doctorx-hardening' );
		$file  = isset( $early['file'] ) ? (string) $early['file'] : '';
		if ( '' !== $file && is_file( $file ) ) {
			$text = (string) $fs->get_contents( $file );
			$new  = self::without_ours( $text );
			if ( $new !== $text ) {
				self::keep_copy( $file, $text );
				$ok = self::put_settings( $file, rtrim( $new ) . ( '' !== trim( $new ) ? "\n" : '' ) );
				if ( ! $ok ) {
					/* translators: %s: a file path */
					$msg = sprintf( __( 'Our lines could not be taken out of %s. Take out the lines between the two "DoctorX Hardening Firewall" lines by hand.', 'doctorx-hardening' ), $file );
				}
			}
		}
		if ( isset( $early['kind'] ) && 'manual' === $early['kind'] ) {
			$msg = __( 'The early file now does nothing more. Take the auto_prepend_file line out of the server settings by hand.', 'doctorx-hardening' );
		}
		// PHP may read the old settings for a few more minutes, so the early file stays, doing nothing but running the
		// earlier file (a missing file named in the settings would stop every page).
		// When the state no longer names the earlier file (taken out once already, when the plugin was switched off),
		// the early file's own "drx-was" line still does.
		$boot = self::boot_file();
		if ( '' !== $boot && is_file( $boot ) ) {
			$prev = isset( $early['prev'] ) ? (string) $early['prev'] : self::boot_was( (string) $fs->get_contents( $boot ) );
			self::write_file( $boot, self::boot_code( $prev, false ) );
		}
		if ( ! $parked ) {
			self::save( array( 'early' => 0 ) );
		}
		self::set_state(
			array(
				'early'  => $ok ? array() : $early,
				'parked' => $parked && ! empty( $early ) ? 1 : 0,
			)
		);
		return array(
			'ok'  => (bool) $ok,
			'msg' => $msg,
		);
	}

	/**
	 * Where the firewall runs in this request.
	 *
	 * @return string early, mu, plugin, or '' (off, or the command line).
	 */
	public static function running() {
		return DoctorX_Hardening_Firewall_Engine::how();
	}

	/**
	 * What is missing for the firewall to run as asked (files the five-minute work checks).
	 *
	 * @return string[] Plain words, empty when nothing is missing.
	 */
	public static function missing() {
		$out = array();
		if ( ! self::on() ) {
			return $out;
		}
		$dir = self::data_dir();
		if ( '' === $dir || ! is_file( $dir . '/config.php' ) ) {
			$out[] = __( 'The firewall settings file is missing.', 'doctorx-hardening' );
		}
		if ( ! is_file( self::engine_file() ) ) {
			$out[] = __( 'The firewall engine file is missing from the plugin.', 'doctorx-hardening' );
		}
		$st = self::state();
		if ( ! empty( self::settings()['early'] ) && ! empty( $st['early']['kind'] ) && 'manual' !== $st['early']['kind'] ) {
			$boot = self::boot_file();
			if ( '' === $boot || ! is_file( $boot ) ) {
				$out[] = __( 'The early file is missing.', 'doctorx-hardening' );
			}
			$file = (string) $st['early']['file'];
			if ( ! is_file( $file ) || false === strpos( (string) self::fs()->get_contents( $file ), '; BEGIN ' . self::MARK ) && false === strpos( (string) self::fs()->get_contents( $file ), '# BEGIN ' . self::MARK ) ) {
				/* translators: %s: a file path */
				$out[] = sprintf( __( 'The early line is missing from %s.', 'doctorx-hardening' ), $file );
			}
		}
		return $out;
	}

	/* ------------------------------------------------------------------ the admin cookie */

	/** @return string The admin cookie's name. */
	public static function cookie_name() {
		return 'drxh_fw_' . ( defined( 'COOKIEHASH' ) ? substr( (string) COOKIEHASH, 0, 12 ) : 'x' );
	}

	/**
	 * The level a person gets: a for an administrator (a super admin on a network), e for anybody who writes posts.
	 *
	 * @param int $user_id User.
	 * @return string
	 */
	public static function level_of( $user_id ) {
		$user_id = (int) $user_id;
		if ( $user_id <= 0 ) {
			return '';
		}
		if ( user_can( $user_id, 'manage_options' ) && ( ! is_multisite() || is_super_admin( $user_id ) ) ) {
			return 'a';
		}
		return user_can( $user_id, 'edit_posts' ) ? 'e' : '';
	}

	/**
	 * The admin cookie's value.
	 *
	 * @param int    $user_id   User.
	 * @param int    $exp       Its end.
	 * @param string $lvl       Level.
	 * @param string $logged_in The WordPress sign-in cookie it goes with.
	 * @return string
	 */
	public static function cookie_value( $user_id, $exp, $lvl, $logged_in ) {
		$secret = (string) self::settings()['secret'];
		return (int) $user_id . '|' . (int) $exp . '|' . $lvl . '|' . DoctorX_Hardening_Firewall_Engine::cookie_mac( (string) (int) $user_id, (string) (int) $exp, $lvl, (string) $logged_in, $secret );
	}

	/**
	 * Send the admin cookie.
	 *
	 * @param string $value Value ('' to clear it).
	 * @param int    $exp   Its end (0: when the browser closes).
	 */
	private static function send_cookie( $value, $exp ) {
		if ( headers_sent() ) {
			return;
		}
		$secure = is_ssl() || 'https' === wp_parse_url( home_url(), PHP_URL_SCHEME );
		$domain = defined( 'COOKIE_DOMAIN' ) && COOKIE_DOMAIN ? (string) COOKIE_DOMAIN : '';
		if ( '' === $value ) {
			setcookie( self::cookie_name(), ' ', time() - YEAR_IN_SECONDS, '/', $domain, $secure, true );
			return;
		}
		setcookie( self::cookie_name(), $value, (int) $exp, '/', $domain, $secure, true );
	}

	/**
	 * A person signed in: their admin cookie goes with the new sign-in cookie.
	 *
	 * @param string $logged_in  The sign-in cookie's value.
	 * @param int    $expire     When the browser drops it (0: when it closes).
	 * @param int    $expiration When it ends.
	 * @param int    $user_id    User.
	 */
	public static function cookie_signed_in( $logged_in, $expire, $expiration, $user_id ) {
		$lvl = self::level_of( (int) $user_id );
		if ( '' === $lvl || '' === (string) self::settings()['secret'] ) {
			return;
		}
		self::send_cookie( self::cookie_value( (int) $user_id, (int) $expiration, $lvl, (string) $logged_in ), (int) $expire );
	}

	/** A person signed out. */
	public static function cookie_clear() {
		self::send_cookie( '', 0 );
	}

	/**
	 * A signed-in person whose admin cookie is missing or no longer right (signed in before the firewall was switched
	 * on, or their role changed) gets it now.
	 */
	public static function cookie_check() {
		if ( '' === (string) self::settings()['secret'] || ! is_user_logged_in() || ! defined( 'LOGGED_IN_COOKIE' ) ) {
			return;
		}
		$logged_in = sanitize_text_field( (string) filter_input( INPUT_COOKIE, LOGGED_IN_COOKIE, FILTER_UNSAFE_RAW ) );
		$have      = sanitize_text_field( (string) filter_input( INPUT_COOKIE, self::cookie_name(), FILTER_UNSAFE_RAW ) );
		if ( '' === $logged_in ) {
			return; // Signed in some other way (an application password): no browser cookie to go with.
		}
		$uid = get_current_user_id();
		$lvl = self::level_of( $uid );
		if ( '' === $lvl ) {
			if ( '' !== $have ) {
				self::send_cookie( '', 0 );
			}
			return;
		}
		$p   = wp_parse_auth_cookie( $logged_in, 'logged_in' );
		$exp = is_array( $p ) && isset( $p['expiration'] ) ? (int) $p['expiration'] : time() + DAY_IN_SECONDS;
		$req = array( 'cookies' => array( self::cookie_name() => $have, LOGGED_IN_COOKIE => $logged_in ) );
		$cfg = array(
			'admin_cookie' => self::cookie_name(),
			'logged_in'    => LOGGED_IN_COOKIE,
			'secret'       => (string) self::settings()['secret'],
		);
		if ( DoctorX_Hardening_Firewall_Engine::level( $req, $cfg ) !== $lvl ) {
			self::send_cookie( self::cookie_value( $uid, $exp, $lvl, $logged_in ), $exp ); // Lasts as long as the sign-in it belongs to, also past a browser restart.
		}
	}

	/* ------------------------------------------------------------------ background work */

	/**
	 * The five-minute interval (its name is translated only once translations are loaded).
	 *
	 * @param array $s Intervals.
	 * @return array
	 */
	public static function every( $s ) {
		if ( ! isset( $s[ self::EVERY ] ) ) {
			$s[ self::EVERY ] = array(
				'interval' => 5 * MINUTE_IN_SECONDS,
				'display'  => did_action( 'init' ) ? __( 'Every five minutes', 'doctorx-hardening' ) : 'Every five minutes',
			);
		}
		return $s;
	}

	/** On init: the background work is scheduled while the firewall is on, and back after the plugin was switched on again. */
	public static function ensure() {
		$on = self::on() && ( ! is_multisite() || is_main_site() ); // One firewall for a network: its work runs on the main site.
		if ( $on && ! wp_next_scheduled( self::TICK ) ) {
			wp_schedule_event( time() + 60, self::EVERY, self::TICK );
		} elseif ( ! $on && wp_next_scheduled( self::TICK ) ) {
			wp_clear_scheduled_hook( self::TICK );
		}
		DoctorX_Hardening_Firewall_Feed::ensure( $on );
		if ( $on && ( is_admin() || wp_doing_cron() ) ) {
			$st = self::state();
			if ( ! empty( $st['parked'] ) && ! empty( self::settings()['early'] ) && ( ! defined( 'WP_CLI' ) || ! WP_CLI ) ) {
				self::install_early(); // Switched off with the plugin: back as it was.
			}
		}
	}

	/** Every five minutes while the firewall is on. */
	public static function tick() {
		if ( ! self::on() ) {
			return;
		}
		self::seen_here();
		self::expire_blocks();
		self::install();
		self::burst_alert();
		self::check_running();
		self::look_up_names();
		DoctorX_Hardening_Firewall_Log::prune();
	}

	/** Note the server's own address and how PHP runs (on a web request only; the command line sees neither). */
	public static function seen_here() {
		if ( in_array( PHP_SAPI, array( 'cli', 'phpdbg' ), true ) ) {
			return;
		}
		$st     = self::state();
		$server = isset( $st['server'] ) ? (array) $st['server'] : array();
		$own    = isset( $_SERVER['SERVER_ADDR'] ) ? DoctorX_Hardening_Firewall_Engine::plain( sanitize_text_field( wp_unslash( $_SERVER['SERVER_ADDR'] ) ) ) : '';
		if ( '' !== $own && ! in_array( $own, $server, true ) ) {
			$server[] = $own;
		}
		self::set_state(
			array(
				'server' => array_slice( $server, -8 ),
				'sapi'   => PHP_SAPI,
			)
		);
	}

	/** Blocks by hand past their time are taken off the list. */
	private static function expire_blocks() {
		$all = self::blocks();
		$now = time();
		$out = array_filter(
			$all,
			static function ( $b ) use ( $now ) {
				return 0 === (int) $b['until'] || (int) $b['until'] > $now;
			}
		);
		if ( count( $out ) !== count( $all ) ) {
			if ( $out ) {
				self::put( self::BLOCKS, $out, false );
			} else {
				self::drop_option( self::BLOCKS );
			}
			self::sync_countries();
		}
	}

	/** Many attacks refused in a short time: an alert, at most once in four hours. */
	public static function burst_alert() {
		$dir = self::data_dir();
		if ( '' === $dir ) {
			return;
		}
		$b    = DoctorX_Hardening_Firewall_Engine::read( $dir . '/burst.php' );
		$fire = isset( $b['fire'] ) ? (int) $b['fire'] : 0;
		$st   = self::state();
		if ( $fire <= ( isset( $st['burst_seen'] ) ? (int) $st['burst_seen'] : 0 ) ) {
			return;
		}
		$send = time() - ( isset( $st['burst_sent'] ) ? (int) $st['burst_sent'] : 0 ) >= self::BURST_GAP;
		self::set_state(
			array(
				'burst_seen' => $fire,
				'burst_sent' => $send ? time() : ( isset( $st['burst_sent'] ) ? (int) $st['burst_sent'] : 0 ),
			)
		);
		if ( ! $send ) {
			return;
		}
		$s     = self::settings();
		$lines = array(
			/* translators: 1: number of attacks, 2: number of minutes */
			sprintf( __( '%1$d attacks were refused in %2$d minutes.', 'doctorx-hardening' ), isset( $b['n'] ) ? (int) $b['n'] : (int) $s['burst_n'], intdiv( (int) $s['burst_secs'], 60 ) ),
			/* translators: %s: the website address */
			sprintf( __( 'Website: %s', 'doctorx-hardening' ), home_url( '/' ) ),
		);
		foreach ( DoctorX_Hardening_Firewall_Log::top_reasons( 3600 ) as $why => $n ) {
			/* translators: 1: a reason, 2: a number */
			$lines[] = sprintf( __( '%1$s: %2$d in the last hour', 'doctorx-hardening' ), DoctorX_Hardening_Firewall_Log::reason_label( $why ), $n );
		}
		$lines[] = __( 'The newest refused requests are on Settings, Hardening, Firewall.', 'doctorx-hardening' );
		self::event( 'waf_burst', __( 'Many attacks refused by the firewall', 'doctorx-hardening' ), $lines, 'high' );
	}

	/** A file the firewall needs went missing: an alert, once a day for each fault. */
	public static function check_running() {
		$missing = self::missing();
		$st      = self::state();
		$sent    = isset( $st['off_sent'] ) && is_array( $st['off_sent'] ) ? $st['off_sent'] : array();
		$key     = $missing ? md5( implode( '|', $missing ) ) : '';
		if ( '' === $key ) {
			if ( $sent ) {
				self::set_state( array( 'off_sent' => array() ) );
			}
			return;
		}
		if ( isset( $sent[ $key ] ) && (int) $sent[ $key ] > time() - DAY_IN_SECONDS ) {
			return;
		}
		self::set_state( array( 'off_sent' => array( $key => time() ) ) );
		$lines   = $missing;
		$lines[] = __( 'The firewall may not be protecting the website as set up. Open Settings, Hardening, Firewall to put it back.', 'doctorx-hardening' );
		/* translators: %s: the website address */
		$lines[] = sprintf( __( 'Website: %s', 'doctorx-hardening' ), home_url( '/' ) );
		self::event( 'firewall_off', __( 'A firewall file is missing', 'doctorx-hardening' ), $lines, 'high' );
	}

	/**
	 * Look up the names of the addresses the engine put in line: a crawler's name is checked both ways (the name of
	 * the address, then the addresses of the name), so a visitor cannot pass for one. At most 20 at a time and 20
	 * seconds, never while a visitor waits, and only on a site allowed to talk to other servers.
	 */
	public static function look_up_names() {
		$dir = self::data_dir();
		if ( '' === $dir || ! DoctorX_Hardening_Activity_Forward::may_send() ) {
			return;
		}
		$queue = $dir . '/rdns-queue.php';
		$raw   = is_file( $queue ) ? (string) self::fs()->get_contents( $queue ) : '';
		if ( strlen( $raw ) <= strlen( DoctorX_Hardening_Firewall_Engine::HEAD ) ) {
			return;
		}
		self::fs()->put_contents( $queue, DoctorX_Hardening_Firewall_Engine::HEAD, 0644 );
		$seen  = self::names();
		$start = microtime( true );
		$done  = 0;
		$ips   = array_unique( preg_split( '/\s+/', substr( $raw, strlen( DoctorX_Hardening_Firewall_Engine::HEAD ) ), -1, PREG_SPLIT_NO_EMPTY ) );
		foreach ( $ips as $ip ) {
			$ip = DoctorX_Hardening_Firewall_Engine::plain( $ip );
			if ( '' === $ip || ( isset( $seen[ $ip ][1] ) && (int) $seen[ $ip ][1] > time() ) ) {
				continue;
			}
			if ( $done >= 20 || microtime( true ) - $start > 20 ) {
				break;
			}
			++$done;
			$one = self::name_of( $ip );
			if ( null !== $one ) {
				$seen[ $ip ] = $one;
			}
		}
		self::keep_names( $seen );
	}

	/** @return array The names looked up so far: address => array( family, until, host name ). */
	public static function names() {
		$dir = self::data_dir();
		return '' !== $dir && is_file( $dir . '/rdns.php' ) ? DoctorX_Hardening_Firewall_Engine::read( $dir . '/rdns.php' ) : array();
	}

	/**
	 * Keep the names (those past their time and the oldest beyond 5000 dropped).
	 *
	 * @param array $seen Names.
	 */
	public static function keep_names( array $seen ) {
		$dir = self::data_dir();
		if ( '' === $dir ) {
			return;
		}
		$now  = time();
		$seen = array_filter(
			$seen,
			static function ( $one ) use ( $now ) {
				return is_array( $one ) && isset( $one[1] ) && (int) $one[1] > $now;
			}
		);
		if ( count( $seen ) > 5000 ) {
			uasort(
				$seen,
				static function ( $a, $b ) {
					return (int) $a[1] - (int) $b[1];
				}
			);
			$seen = array_slice( $seen, -5000, null, true );
		}
		// A data file read as text, not a PHP file: a server that never checks its cached PHP files still sees new names.
		self::write_file( $dir . '/rdns.php', DoctorX_Hardening_Firewall_Engine::HEAD . wp_json_encode( $seen ) );
	}

	/**
	 * The name of one address, and the crawler family it belongs to when the name is one of theirs and points back.
	 *
	 * @param string $ip Address.
	 * @return array|null array( family or '', until, host name ), or null when the lookup failed (tried again later).
	 */
	public static function name_of( $ip ) {
		$host = gethostbyaddr( $ip );
		if ( false === $host ) {
			return null;
		}
		$host = strtolower( rtrim( (string) $host, '.' ) );
		if ( '' === $host || $host === $ip ) {
			// No name, or the look-up timed out (both give the address back): neither proof nor disproof, asked again in an hour.
			return array( '', time() + HOUR_IN_SECONDS, '' );
		}
		$fam = self::family_of_host( $host );
		if ( '' === $fam ) {
			return array( '', time() + DAY_IN_SECONDS, $host );
		}
		$back = self::addresses_of( $host, false !== strpos( $ip, ':' ) );
		if ( null === $back ) {
			return null;
		}
		$bin = inet_pton( $ip );
		foreach ( $back as $b ) {
			if ( inet_pton( $b ) === $bin ) {
				return array( $fam, time() + 7 * DAY_IN_SECONDS, $host );
			}
		}
		return array( '', time() + DAY_IN_SECONDS, $host );
	}

	/**
	 * The crawler family whose own host names end like this one: crawl-66-249-66-1.googlebot.com is google,
	 * googlebot.com.example.net and evilgooglebot.com are nobody.
	 *
	 * @param string $host Host name.
	 * @return string Family, or ''.
	 */
	public static function family_of_host( $host ) {
		$host = strtolower( rtrim( (string) $host, '.' ) );
		foreach ( DoctorX_Hardening_Firewall_Engine::FAMILIES as $fam => $one ) {
			foreach ( (array) $one[1] as $suffix ) {
				$suffix = ltrim( strtolower( (string) $suffix ), '.' );
				if ( '' !== $suffix && ( $host === $suffix || '.' . $suffix === substr( $host, -strlen( $suffix ) - 1 ) ) ) {
					return $fam;
				}
			}
		}
		return '';
	}

	/**
	 * The addresses a name points to.
	 *
	 * @param string $host Name.
	 * @param bool   $six  IPv6.
	 * @return string[]|null Null when the lookup failed.
	 */
	private static function addresses_of( $host, $six ) {
		if ( ! $six ) {
			$got = gethostbynamel( $host );
			return is_array( $got ) ? $got : array();
		}
		$got = dns_get_record( $host, DNS_AAAA );
		if ( ! is_array( $got ) ) {
			return null;
		}
		$out = array();
		foreach ( $got as $r ) {
			if ( isset( $r['ipv6'] ) ) {
				$out[] = (string) $r['ipv6'];
			}
		}
		return $out;
	}

	/**
	 * Tell the alerts what happened. The firewall sends no mail itself.
	 *
	 * @param string   $kind    waf_burst, firewall_off.
	 * @param string   $subject Subject.
	 * @param string[] $lines   Plain lines (no secret, no request body).
	 * @param string   $level   critical, high, medium or low.
	 */
	public static function event( $kind, $subject, array $lines, $level ) {
		/**
		 * A security event for the alerts to send (DoctorX Hardening's own alerts, or another plugin).
		 *
		 * @param string   $kind    What happened, as a short name.
		 * @param string   $subject A subject line.
		 * @param string[] $lines   Plain lines.
		 * @param string   $level   critical, high, medium or low.
		 */
		do_action( 'doctorx_hardening_security_event', (string) $kind, (string) $subject, array_map( 'strval', $lines ), (string) $level );
	}

	/* ------------------------------------------------------------------ switched off and removed */

	/**
	 * The plugin is switched off: the early line is taken out of the PHP settings (it comes back when the plugin is
	 * switched on), and the must-use loader stops by itself.
	 *
	 * @param bool $network_wide Switched off for the whole network.
	 */
	public static function deactivated( $network_wide = false ) {
		if ( is_multisite() && ! $network_wide ) {
			return; // One site of a network: the firewall goes on for the others.
		}
		wp_clear_scheduled_hook( self::TICK );
		wp_clear_scheduled_hook( DoctorX_Hardening_Firewall_Feed::HOOK );
		if ( class_exists( 'DoctorX_Hardening_Drop_List' ) ) {
			wp_clear_scheduled_hook( DoctorX_Hardening_Drop_List::HOOK ); // Set again by its own init when the plugin is back.
		}
		if ( ! self::on() ) {
			return;
		}
		$st = self::state();
		if ( ! empty( $st['early']['kind'] ) ) {
			self::remove_early( true );
		}
		self::event(
			'firewall_off',
			__( 'The firewall was switched off', 'doctorx-hardening' ),
			array(
				__( 'DoctorX Hardening was deactivated, so its firewall stopped.', 'doctorx-hardening' ),
				/* translators: %s: the website address */
				sprintf( __( 'Website: %s', 'doctorx-hardening' ), home_url( '/' ) ),
			),
			'high'
		);
	}

	/**
	 * Everything the firewall wrote goes (uninstall). The early file stays as a file that does nothing but run the
	 * earlier one, as long as a PHP setting may still name it: a missing file named there would stop every page.
	 */
	public static function remove_all() {
		$st = self::state();
		if ( ! empty( $st['early'] ) || ! empty( $st['parked'] ) ) {
			self::remove_early( true );
		}
		$fs  = self::fs();
		$mu  = self::mu_file();
		$dir = self::data_dir();
		if ( is_file( $mu ) ) {
			$fs->delete( $mu );
		}
		if ( '' !== $dir ) {
			// The copies of .user.ini or .htaccess as they were before the firewall changed them stay too: they are
			// the way back. They cannot be read over the web (their first line ends PHP, and the folder is closed).
			$copies = (array) glob( $dir . '/was-*.php' );
			$keep   = is_file( $dir . '/boot.php' ) || ! empty( $copies );
			foreach ( (array) glob( $dir . '/b/*' ) as $f ) {
				$fs->delete( (string) $f );
			}
			$fs->rmdir( $dir . '/b' );
			// Two patterns, not GLOB_BRACE, which some systems (Alpine, Solaris) do not have.
			foreach ( array_merge( (array) glob( $dir . '/*' ), (array) glob( $dir . '/.*' ) ) as $f ) {
				$name = basename( (string) $f );
				if ( '.' === $name || '..' === $name || 0 === strpos( $name, 'was-' ) || ( $keep && in_array( $name, array( 'boot.php', '.htaccess', 'index.php' ), true ) ) ) {
					continue;
				}
				$fs->delete( (string) $f );
			}
			if ( ! $keep ) {
				$fs->rmdir( $dir );
			}
		}
		foreach ( array( self::OPTION, self::BLOCKS, self::STATE, DoctorX_Hardening_Firewall_Feed::OPTION ) as $o ) {
			self::drop_option( $o );
		}
		self::$settings = null;
	}
}
