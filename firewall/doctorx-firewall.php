<?php
/**
 * DoctorX Hardening firewall: the part that runs before WordPress, or as the first must-use plugin.
 *
 * Loading this file runs nothing: it holds one class. The early file or the must-use loader that DoctorX Hardening
 * writes calls DoctorX_Hardening_Firewall_Engine::run() with the path of a small config file that WordPress keeps in
 * step. The engine needs no WordPress and no database. When anything goes wrong the request goes through (it fails
 * open).
 *
 * @package DoctorX_Hardening
 */

if ( ! defined( 'ABSPATH' ) ) {
	// Outside WordPress only the early start line that DoctorX Hardening writes may load this file.
	if ( ! defined( 'DOCTORX_HARDENING_FW_EARLY' ) ) {
		exit;
	}
}

/**
 * Looks at one request, then lets it through, notes it, slows it down or refuses it.
 */
final class DoctorX_Hardening_Firewall_Engine {

	/** The config format this engine reads. A config of another format is not used, and the request goes through. */
	const FORMAT = 1;

	/** How many small files hold the counts and the automatic blocks. */
	const BUCKETS = 64;

	/** The first line of every data file, so a browser that asks for one gets nothing. */
	const HEAD = "<?php exit; ?>\n";

	/** The small file beside the config that names the config written last (see load()). */
	const STAMP = 'stamp.php';

	/** Places a rule may look that hold what a visitor typed or sent (signed-in editors skip those rules). */
	const BODY = array( 'args', 'names', 'query', 'files', 'filebody', 'cookies' );

	/** Files a page loads by itself. The same list as DoctorX_Hardening_Probe_Ban::is_page_file(): never counted. */
	const PAGE_FILES = '/\.(map|js|css|png|jpe?g|gif|webp|svg|ico|woff2?|ttf|eot|pbf|mp4|webm|avif|json)$/i';

	/** Query keys whose values are never written to the log. */
	const SECRET_KEYS = '/pass|pwd|token|secret|key|auth|nonce|code|sig|session|otp|hash|mail|card|cvv|cvc|iban|phone/i';

	/** Reasons that count toward the burst alert (attacks, not addresses already blocked). */
	const ATTACKS = array( 'rule', 'banned-url', 'bad-post', 'fake-crawler' );

	/**
	 * Crawler families: what the user agent says, and the host names their own addresses carry (checked both ways
	 * by WordPress in the background, never while a visitor waits).
	 */
	const FAMILIES = array(
		'google'     => array( '/googlebot|googleother|google-inspectiontool|storebot-google|adsbot-google|mediapartners-google|apis-google|feedfetcher-google|google-site-verification/i', array( '.googlebot.com', '.google.com' ) ),
		'bing'       => array( '/bingbot|msnbot|bingpreview|adidxbot/i', array( '.search.msn.com' ) ),
		'openai'     => array( '/oai-searchbot|chatgpt-user|gptbot/i', array() ),
		'perplexity' => array( '/perplexitybot|perplexity-user/i', array() ),
		'anthropic'  => array( '/claude-searchbot|claude-user|claudebot/i', array() ),
		'apple'      => array( '/applebot/i', array( '.applebot.apple.com' ) ),
		'duckduckgo' => array( '/duckduckbot|duckassistbot/i', array() ),
		'yandex'     => array( '/yandexbot|yandeximages|yandexmobilebot|yandexvideo|yandexnews|yandex\.com\/bots/i', array( '.yandex.ru', '.yandex.net', '.yandex.com' ) ),
	);

	/** WordPress's own password fields (sign-in, profile, new password, protected post): sent, never read by the rules. */
	const PASSWORD_FIELDS = array( 'pwd', 'pass1', 'pass2', 'pass1-text', 'post_password' );

	/** @var string|null How the engine ran in this request: early, mu, or null when it has not run. */
	private static $how = null;

	/** @var array|null The config in use for this request. */
	private static $config = null;

	/** @var array|null The request as the engine read it. */
	private static $req = null;

	/** @var array|null What the engine decided for this request. */
	private static $verdict = null;

	/** @var array Data files read in this request. */
	private static $files = array();

	/**
	 * Look at this request. Called once by the early file or the must-use loader; a second call does nothing.
	 *
	 * @param string     $config_file The config WordPress keeps in step.
	 * @param string     $how         early or mu.
	 * @param array|null $uploads     The upload list of this request (PHP has no filtered reader for it).
	 */
	public static function run( $config_file, $how, $uploads = null ) {
		if ( null !== self::$how || in_array( PHP_SAPI, array( 'cli', 'phpdbg' ), true ) ) {
			return;
		}
		self::$how = (string) $how;
		try {
			$c = self::load( $config_file );
			if ( null === $c || 'off' === $c['mode'] ) {
				return;
			}
			self::$config  = $c;
			self::$req     = self::request( is_array( $uploads ) ? $uploads : array() );
			self::$verdict = self::decide( self::$req, $c, true );
			self::act( self::$verdict, self::$req, $c );
		} catch ( Throwable $e ) {
			self::$verdict = array(
				'act' => 'pass',
				'why' => 'error',
			);
		}
	}

	/**
	 * How the engine ran in this request.
	 *
	 * @return string early, mu, or '' when it did not run (switched off, the command line, or not installed).
	 */
	public static function how() {
		return null === self::$config ? '' : (string) self::$how;
	}

	/**
	 * What the engine decided for this request (empty when it did not run).
	 *
	 * @return array
	 */
	public static function verdict() {
		return is_array( self::$verdict ) ? self::$verdict : array();
	}

	/**
	 * Read a config file.
	 *
	 * @param string $file Path.
	 * @return array|null The config with every key, or null when it is missing or of another format.
	 */
	public static function load( $file ) {
		$file = (string) $file;
		if ( '' === $file || ! is_file( $file ) ) {
			return null;
		}
		$c = include $file;
		// Another PHP process (WordPress's background work run from the command line) may have written a newer config
		// while the opcode cache here still holds the old one. The stamp file names the newest: when it differs, the
		// cached copy is dropped and the file read again.
		if ( is_array( $c ) && isset( $c['stamp'] ) && self::opcache_may_drop() ) {
			$now = self::stamp( dirname( $file ) );
			if ( '' !== $now && (string) $c['stamp'] !== $now && opcache_invalidate( $file, true ) ) {
				$c = include $file;
			}
		}
		if ( ! is_array( $c ) || ! isset( $c['v'], $c['mode'] ) || self::FORMAT !== (int) $c['v'] ) {
			return null;
		}
		return $c + self::blank();
	}

	/**
	 * The stamp of the config written last.
	 *
	 * @param string $dir The data folder.
	 * @return string '' when there is none.
	 */
	public static function stamp( $dir ) {
		$f = (string) $dir . '/' . self::STAMP;
		if ( ! is_file( $f ) ) {
			return '';
		}
		$raw = (string) file_get_contents( $f );
		return 0 === strpos( $raw, self::HEAD ) ? trim( substr( $raw, strlen( self::HEAD ) ) ) : '';
	}

	/**
	 * Is the opcode cache on here, and may this file drop a file from it (opcache.restrict_api not set)?
	 *
	 * @return bool
	 */
	private static function opcache_may_drop() {
		return function_exists( 'opcache_invalidate' ) && filter_var( ini_get( 'opcache.enable' ), FILTER_VALIDATE_BOOLEAN ) && '' === (string) ini_get( 'opcache.restrict_api' );
	}

	/**
	 * A config with every key and nothing switched on.
	 *
	 * @return array
	 */
	public static function blank() {
		$off = array( 0, 'off' );
		return array(
			'v'            => self::FORMAT,
			'stamp'        => '',
			'mode'         => 'off',
			'data'         => '',
			'secret'       => '',
			'admin_cookie' => '',
			'logged_in'    => '',
			'ip'           => array(),
			'cf'           => false,
			'edges'        => '',
			'never'        => '',
			'server'       => '',
			'rules_off'    => array(),
			'limits'       => array(
				'all'  => $off,
				'hum'  => $off,
				'cra'  => $off,
				'h4'   => $off,
				'c4'   => $off,
				'scan' => $off,
			),
			'block_secs'   => 86400,
			'allowed404'   => array(),
			'probe'        => array(),
			'crawler_words' => array(),
			'crawlers'     => array(),
			'block_fake'   => false,
			'bad_post'     => false,
			'post_ok'      => array(),
			'banned_urls'  => array(),
			'blocks'       => array(),
			'bans'         => array(),
			'country_src'  => '',
			'drop_on'      => false,
			'drop'         => array(),
			'burst'        => array( 100, 600 ),
			'log_max'      => 3000000,
			'apcu'         => true,
		);
	}

	/**
	 * This request, read from what PHP received. A firewall has to look at the whole request (its address, browser
	 * name, cookies, query and form fields) to match its rules against it: all of it is looked at in memory only,
	 * never sent anywhere. The log on this server keeps the address, the address asked for (values that look secret
	 * taken out), the browser name and the part that met a rule, never a form body, a cookie or a password.
	 *
	 * @param array $uploads The upload list of this request.
	 * @return array
	 */
	public static function request( array $uploads = array() ) {
		$s    = $_SERVER;
		$get  = filter_input_array( INPUT_GET );
		$post = filter_input_array( INPUT_POST );
		$json = array();
		$type = isset( $s['CONTENT_TYPE'] ) ? strtolower( (string) $s['CONTENT_TYPE'] ) : '';
		$len  = isset( $s['CONTENT_LENGTH'] ) ? (int) $s['CONTENT_LENGTH'] : 0;
		if ( false !== strpos( $type, 'json' ) && $len > 0 && $len <= 262144 ) {
			$raw  = file_get_contents( 'php://input' );
			$json = is_string( $raw ) ? json_decode( $raw, true ) : null;
		}
		return self::make(
			array(
				'server' => $s,
				'get'    => is_array( $get ) ? $get : array(),
				'post'   => is_array( $post ) ? $post : array(),
				'json'   => is_array( $json ) ? $json : array(),
				'cookie' => $_COOKIE,
				'files'  => $uploads,
			)
		);
	}

	/**
	 * A request from its parts (also used by "wp doctorx-hardening firewall test" with made-up parts).
	 *
	 * @param array $p server, get, post, json, cookie, files.
	 * @return array
	 */
	public static function make( array $p ) {
		$s     = isset( $p['server'] ) && is_array( $p['server'] ) ? $p['server'] : array();
		$uri   = isset( $s['REQUEST_URI'] ) ? (string) $s['REQUEST_URI'] : '/';
		$q     = strpos( $uri, '?' );
		$path  = false === $q ? $uri : substr( $uri, 0, $q );
		$query = false === $q ? '' : substr( $uri, $q + 1 );
		$h     = array();
		foreach ( $s as $k => $v ) {
			if ( is_string( $k ) && 0 === strpos( $k, 'HTTP_' ) && is_scalar( $v ) ) {
				$h[ strtolower( str_replace( '_', '-', substr( $k, 5 ) ) ) ] = (string) $v;
			}
		}
		$args  = array();
		$names = array();
		$top   = array();
		foreach ( array( 'get', 'post', 'json' ) as $part ) {
			if ( isset( $p[ $part ] ) && is_array( $p[ $part ] ) ) {
				// WordPress's own password fields are only hashed, never put in a query or a page, and a password may
				// hold any character: the rules do not read them.
				$in = 'post' === $part ? array_diff_key( $p[ $part ], array_flip( self::PASSWORD_FIELDS ) ) : $p[ $part ];
				self::flatten( $in, '', $args, $names, $top, 0 );
			}
		}
		$cookies = array();
		foreach ( ( isset( $p['cookie'] ) && is_array( $p['cookie'] ) ? $p['cookie'] : array() ) as $k => $v ) {
			if ( is_scalar( $v ) ) {
				$cookies[ (string) $k ] = (string) $v;
			}
		}
		return array(
			'server'  => $s,
			'method'  => strtoupper( isset( $s['REQUEST_METHOD'] ) ? (string) $s['REQUEST_METHOD'] : 'GET' ),
			'uri'     => $uri,
			'path'    => self::decoded( $path ),
			'praw'    => $path,
			'query'   => self::decoded( $query ),
			'qraw'    => $query,
			'ua'      => isset( $h['user-agent'] ) ? $h['user-agent'] : '',
			'ref'     => isset( $h['referer'] ) ? $h['referer'] : '',
			'host'    => isset( $h['host'] ) ? strtolower( $h['host'] ) : '',
			'ctype'   => isset( $s['CONTENT_TYPE'] ) ? strtolower( (string) $s['CONTENT_TYPE'] ) : '',
			'h'       => $h,
			'args'    => $args,
			'names'   => $names,
			'top'     => $top,
			'cookies' => $cookies,
			'files'   => self::uploads( isset( $p['files'] ) && is_array( $p['files'] ) ? $p['files'] : array() ),
		);
	}

	/**
	 * Decoded once, and once more when it still holds percent signs (a doubly encoded attack).
	 *
	 * @param string $v Text.
	 * @return string
	 */
	public static function decoded( $v ) {
		$v = rawurldecode( (string) $v );
		if ( preg_match( '/%[0-9a-f]{2}/i', $v ) ) {
			$v = rawurldecode( $v );
		}
		return $v;
	}

	/**
	 * Every value of a form or a JSON body, with its name, at most 1,000 of them and 64 KB each.
	 *
	 * @param array  $in    Values.
	 * @param string $pre   Name so far.
	 * @param array  $args  Out: array( name, value ) pairs.
	 * @param array  $names Out: every name.
	 * @param array  $top   Out: top-level name => values.
	 * @param int    $depth How deep.
	 */
	private static function flatten( array $in, $pre, array &$args, array &$names, array &$top, $depth ) {
		foreach ( $in as $k => $v ) {
			if ( count( $args ) >= 1000 || $depth > 10 ) {
				return;
			}
			$name    = '' === $pre ? (string) $k : $pre . '[' . $k . ']';
			$names[] = (string) $k;
			if ( is_array( $v ) ) {
				self::flatten( $v, $name, $args, $names, $top, $depth + 1 );
				continue;
			}
			if ( ! is_scalar( $v ) ) {
				continue;
			}
			$v      = substr( (string) $v, 0, 65536 );
			$args[] = array( $name, $v );
			$first  = '' === $pre ? (string) $k : (string) strtok( $pre, '[' );
			if ( ! isset( $top[ $first ] ) ) {
				$top[ $first ] = array();
			}
			$top[ $first ][] = $v;
		}
	}

	/**
	 * The uploaded files: the name the sender gave each and where PHP put it.
	 *
	 * @param array $files The upload list.
	 * @return array array( name, temporary path ) pairs.
	 */
	private static function uploads( array $files ) {
		$out  = array();
		$walk = static function ( $name, $tmp ) use ( &$walk, &$out ) {
			if ( count( $out ) >= 100 ) {
				return;
			}
			if ( is_array( $name ) ) {
				foreach ( $name as $k => $n ) {
					$walk( $n, is_array( $tmp ) && isset( $tmp[ $k ] ) ? $tmp[ $k ] : '' );
				}
				return;
			}
			if ( is_scalar( $name ) && '' !== (string) $name ) {
				$out[] = array( (string) $name, is_scalar( $tmp ) ? (string) $tmp : '' );
			}
		};
		foreach ( $files as $f ) {
			if ( is_array( $f ) && isset( $f['name'] ) ) {
				$walk( $f['name'], isset( $f['tmp_name'] ) ? $f['tmp_name'] : '' );
			}
		}
		return $out;
	}

	/**
	 * Decide what to do with a request. Without $live nothing is counted or written (the "test" command).
	 *
	 * @param array $req  The request.
	 * @param array $c    The config.
	 * @param bool  $live Count it and remember blocks.
	 * @return array act (pass, would, block, throttle), why, rule, what, in, ip, key, never, level, family, until,
	 *               auto (seconds to block the address for), ref.
	 */
	public static function decide( array $req, array $c, $live = false ) {
		$c   = $c + self::blank();
		$ip  = self::ip( $req['server'], (array) $c['ip'] );
		$d   = array(
			'act'    => 'pass',
			'why'    => '',
			'rule'   => '',
			'what'   => '',
			'in'     => '',
			'ip'     => $ip,
			'key'    => self::key( $ip ),
			'never'  => '',
			'level'  => self::level( $req, $c ),
			'family' => '',
			'crawly' => self::crawly( $req['ua'], (array) $c['crawler_words'] ),
			'auto'   => 0,
			'ref'    => 0,
			'cc'     => self::cf_country( $req, $c ),
		);
		if ( 'a' === $d['level'] ) {
			return $d;
		}
		if ( self::never( $ip, $c ) ) {
			$d['never'] = 'trusted';
		}
		$fam = self::family( $req['ua'] );
		if ( '' !== $fam ) {
			$d['family'] = $fam;
			$state       = self::crawler_state( $ip, $fam, $c, $live && '' === $d['never'] );
			if ( 'yes' === $state ) {
				$d['never'] = 'crawler';
			} elseif ( 'fake' === $state && ! empty( $c['block_fake'] ) && in_array( $fam, array( 'google', 'bing' ), true ) ) {
				return self::hit( $d, $c, 'fake-crawler', '', 'Says it is a ' . ucfirst( $fam ) . ' crawler but its address is not one of theirs', (int) $c['block_secs'] );
			}
		}
		$hit = self::blocked( $req, $c, $d );
		if ( null !== $hit ) {
			return self::hit( $d, $c, $hit[0], '', $hit[1], 0 );
		}
		$path = strtolower( $req['path'] );
		foreach ( (array) $c['banned_urls'] as $re ) {
			if ( is_string( $re ) && 1 === preg_match( $re, $req['path'] ) ) {
				return self::hit( $d, $c, 'banned-url', '', 'Asked for a banned address', (int) $c['block_secs'] );
			}
		}
		if ( ! empty( $c['bad_post'] ) && 'POST' === $req['method'] && '' === trim( $req['ua'] ) && '' === trim( $req['ref'] ) && ! self::api( $req, $c ) ) {
			return self::hit( $d, $c, 'bad-post', '', 'A form sent with no browser name and no page it came from', (int) $c['block_secs'] );
		}
		if ( '' === $d['never'] && '' === $d['level'] ) {
			$rate = self::rates( $req, $c, $d, $path, $live );
			if ( null !== $rate ) {
				return $rate;
			}
		}
		$rule = self::rule_hit( $req, self::rules( $c ), $c, $d['level'] );
		if ( null !== $rule ) {
			$d['rule'] = (string) $rule[0]['id'];
			$d['in']   = $rule[1];
			return self::hit( $d, $c, 'rule', (string) $rule[0]['id'], (string) ( isset( $rule[0]['what'] ) ? $rule[0]['what'] : '' ), 0 );
		}
		return $d;
	}

	/**
	 * Turn a finding into a decision: refused, or only noted for a trusted address, a checked crawler or learning mode.
	 *
	 * @param array  $d    Decision so far.
	 * @param array  $c    Config.
	 * @param string $why  Reason.
	 * @param string $rule Rule id.
	 * @param string $what Plain words.
	 * @param int    $auto Seconds to block the address for (0: only this request).
	 * @param string $act  block or throttle.
	 * @return array
	 */
	private static function hit( array $d, array $c, $why, $rule, $what, $auto, $act = 'block' ) {
		$d['why']  = (string) $why;
		$d['rule'] = '' !== (string) $rule ? (string) $rule : $d['rule'];
		$d['what'] = (string) $what;
		$d['auto'] = (int) $auto;
		$d['act']  = $act;
		if ( '' !== $d['never'] || 'learning' === $c['mode'] ) {
			$d['act']  = 'would';
			$d['auto'] = 0;
			if ( '' === $d['never'] ) {
				$d['never'] = 'learning';
			}
		}
		$d['ref'] = random_int( 100000000, 999999999 );
		return $d;
	}

	/**
	 * Blocks by hand and by list: address, country, browser name, referring page, host name, automatic blocks,
	 * the probe bans and the DROP list.
	 *
	 * @param array $req Request.
	 * @param array $c   Config.
	 * @param array $d   Decision so far.
	 * @return array|null array( why, plain words ).
	 */
	private static function blocked( array $req, array $c, array $d ) {
		$ip  = $d['ip'];
		$now = time();
		$b   = (array) $c['blocks'];
		if ( '' !== $ip && ! empty( $b['ip'] ) ) {
			$bin = inet_pton( $ip );
			$hex = false === $bin ? '' : bin2hex( $bin );
			foreach ( (array) $b['ip'] as $one ) {
				if ( '' !== $hex && is_array( $one ) && isset( $one[0], $one[1] ) && strlen( $hex ) === strlen( (string) $one[0] ) && strcmp( $hex, (string) $one[0] ) >= 0 && strcmp( $hex, (string) $one[1] ) <= 0 && self::alive( $one, $now ) ) {
					return array( 'ip', isset( $one[3] ) && '' !== (string) $one[3] ? (string) $one[3] : 'Address blocked by hand' );
				}
			}
		}
		$cc = 'cf' === $c['country_src'] ? $d['cc'] : '';
		if ( '' !== $cc && isset( $b['country'][ $cc ] ) && ( 0 === (int) $b['country'][ $cc ] || (int) $b['country'][ $cc ] > $now ) ) {
			return array( 'country', 'Country blocked: ' . $cc );
		}
		foreach ( array( 'ua' => $req['ua'], 'ref' => $req['ref'] ) as $kind => $value ) {
			foreach ( ( isset( $b[ $kind ] ) ? (array) $b[ $kind ] : array() ) as $one ) {
				if ( is_array( $one ) && isset( $one[0] ) && self::alive( $one, $now ) && 1 === preg_match( (string) $one[0], (string) $value ) ) {
					return array( $kind, isset( $one[3] ) && '' !== (string) $one[3] ? (string) $one[3] : ( 'ua' === $kind ? 'Browser name blocked' : 'Referring page blocked' ) );
				}
			}
		}
		if ( ! empty( $b['host'] ) ) {
			$name = self::host_name( $ip, $c );
			foreach ( (array) $b['host'] as $one ) {
				if ( '' !== $name && is_array( $one ) && isset( $one[0] ) && self::alive( $one, $now ) && 1 === preg_match( (string) $one[0], $name ) ) {
					return array( 'host', isset( $one[3] ) && '' !== (string) $one[3] ? (string) $one[3] : 'Host name blocked' );
				}
			}
		}
		$auto = self::auto_block( $c, $d['key'] );
		if ( null !== $auto ) {
			return array( 'auto', 'Blocked until ' . gmdate( 'Y-m-d H:i', (int) $auto[0] ) . ' UTC: ' . (string) $auto[1] );
		}
		if ( isset( $c['bans'][ $d['key'] ] ) && (int) $c['bans'][ $d['key'] ] > $now ) {
			return array( 'probe-ban', 'Banned for asking for scanner-only addresses' );
		}
		if ( ! empty( $c['drop_on'] ) && self::has( $ip, (array) $c['drop'] ) ) {
			return array( 'drop', 'On the Spamhaus DROP list' );
		}
		return null;
	}

	/**
	 * Whether a block entry (array( ..., until, ... ) with until at index 2) is still in force.
	 *
	 * @param array $one Entry.
	 * @param int   $now Now.
	 * @return bool
	 */
	private static function alive( array $one, $now ) {
		$until = isset( $one[2] ) ? (int) $one[2] : 0;
		return 0 === $until || $until > $now;
	}

	/**
	 * Cloudflare's country header, trusted only when the request came from one of Cloudflare's own addresses.
	 *
	 * @param array $req Request.
	 * @param array $c   Config.
	 * @return string
	 */
	private static function cf_country( array $req, array $c ) {
		$cc = isset( $req['h']['cf-ipcountry'] ) ? strtoupper( trim( $req['h']['cf-ipcountry'] ) ) : '';
		if ( ! preg_match( '/^[A-Z]{2}$/', $cc ) || 'XX' === $cc || 'T1' === $cc ) {
			return '';
		}
		$remote = isset( $req['server']['REMOTE_ADDR'] ) ? self::plain( (string) $req['server']['REMOTE_ADDR'] ) : '';
		return '' !== $remote && self::in_list( $remote, (string) $c['edges'] ) ? $cc : '';
	}

	/**
	 * Is this request a machine talking to an API or a scheduled task (never counted as a bad form)?
	 *
	 * @param array $req Request.
	 * @param array $c   Config.
	 * @return bool
	 */
	private static function api( array $req, array $c ) {
		$path = strtolower( $req['path'] );
		$q    = strtolower( $req['qraw'] );
		if ( preg_match( '#(?:/wp-cron\.php|/xmlrpc\.php|/admin-ajax\.php|/wp-json(?:/|$))#', $path ) || preg_match( '/(?:^|&)(?:rest_route|wc-api|wc-ajax)=/', $q ) ) {
			return true;
		}
		foreach ( (array) $c['post_ok'] as $re ) {
			if ( is_string( $re ) && 1 === preg_match( $re, $req['path'] ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Count this request against the limits and say whether it is over one.
	 *
	 * @param array  $req  Request.
	 * @param array  $c    Config.
	 * @param array  $d    Decision so far.
	 * @param string $path Lower-case path.
	 * @param bool   $live Count it.
	 * @return array|null A decision when over a limit.
	 */
	private static function rates( array $req, array $c, array $d, $path, $live ) {
		$lim  = (array) $c['limits'];
		$on   = static function ( $k ) use ( $lim ) {
			return isset( $lim[ $k ][0], $lim[ $k ][1] ) && 'off' !== $lim[ $k ][1] && (int) $lim[ $k ][0] > 0;
		};
		$add  = array();
		$read = array();
		if ( $on( 'all' ) ) {
			$add[] = 'all';
		}
		$kind = $d['crawly'] ? 'cra' : 'hum';
		if ( $on( $kind ) ) {
			$add[] = $kind;
		}
		if ( $on( 'scan' ) && '' !== self::probe_of( $path, (array) $c['probe'] ) ) {
			$add[] = 'scan';
		}
		$four = $d['crawly'] ? 'c4' : 'h4';
		if ( $on( $four ) && 'throttle' === $lim[ $four ][1] ) {
			$read[] = $four;
		}
		if ( ! $live || ( ! $add && ! $read ) ) {
			return null;
		}
		$n = self::bump( $c, $d['key'], $add, $read );
		if ( ! is_array( $n ) ) {
			return null;
		}
		$words = array(
			'scan' => 'scanner-only addresses',
			'all'  => 'requests',
			'hum'  => 'requests from a visitor',
			'cra'  => 'requests from a crawler',
			'c4'   => '"not found" answers to a crawler',
			'h4'   => '"not found" answers to a visitor',
		);
		foreach ( array( 'scan', 'all', $kind, $four ) as $k ) {
			if ( isset( $n[ $k ] ) && $n[ $k ] > (int) $lim[ $k ][0] ) {
				$block = 'block' === $lim[ $k ][1];
				$what  = 'More than ' . (int) $lim[ $k ][0] . ' ' . $words[ $k ] . ' in a minute';
				$out   = self::hit( $d, $c, 'rate-' . $k, '', $what, $block ? (int) $c['block_secs'] : 0, $block ? 'block' : 'throttle' );
				// Throttled: only the first one in the minute is written down; the rest are answered the same way.
				$out['quiet'] = ! $block && $n[ $k ] > (int) $lim[ $k ][0] + 1;
				return $out;
			}
		}
		return null;
	}

	/**
	 * Which scanner-only piece a path holds (the probe ban list).
	 *
	 * @param string $path  Lower-case path.
	 * @param array  $probe Pieces.
	 * @return string
	 */
	public static function probe_of( $path, array $probe ) {
		foreach ( $probe as $p ) {
			if ( '' !== (string) $p && false !== strpos( (string) $path, strtolower( (string) $p ) ) ) {
				return (string) $p;
			}
		}
		return '';
	}

	/**
	 * Does the user agent name a crawler at all (the probe ban list of crawler words)?
	 *
	 * @param string $ua    User agent.
	 * @param array  $words Crawler words.
	 * @return bool
	 */
	private static function crawly( $ua, array $words ) {
		$ua = strtolower( (string) $ua );
		foreach ( $words as $w ) {
			if ( '' !== (string) $w && false !== strpos( $ua, (string) $w ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Which checked crawler family a user agent claims to be.
	 *
	 * @param string $ua User agent.
	 * @return string Family, or ''.
	 */
	public static function family( $ua ) {
		$ua = (string) $ua;
		if ( '' === $ua ) {
			return '';
		}
		foreach ( self::FAMILIES as $fam => $one ) {
			if ( 1 === preg_match( $one[0], $ua ) ) {
				return $fam;
			}
		}
		return '';
	}

	/**
	 * Is the address one of that crawler family's own: yes (published range or name checked both ways), fake
	 * (its name was checked and is not theirs), or unknown (not checked yet; it is put in line for WordPress).
	 *
	 * @param string $ip    Address.
	 * @param string $fam   Family.
	 * @param array  $c     Config.
	 * @param bool   $queue Put an unknown address in line.
	 * @return string yes, fake or unknown.
	 */
	public static function crawler_state( $ip, $fam, array $c, $queue = false ) {
		if ( isset( $c['crawlers'][ $fam ] ) && self::has( $ip, (array) $c['crawlers'][ $fam ] ) ) {
			return 'yes';
		}
		$seen = self::rdns( $c );
		if ( isset( $seen[ $ip ] ) && is_array( $seen[ $ip ] ) && (int) $seen[ $ip ][1] > time() ) {
			if ( (string) $seen[ $ip ][0] === $fam ) {
				return 'yes';
			}
			// Fake when a name was read and it is not theirs, or when it has no name and is outside their published ranges.
			// No name and no ranges to check against may be a look-up that failed: a real crawler is never refused for that.
			$named = ! isset( $seen[ $ip ][2] ) || '' !== (string) $seen[ $ip ][2] || ! empty( $c['crawlers'][ $fam ] );
			return self::FAMILIES[ $fam ][1] && $named ? 'fake' : 'unknown';
		}
		if ( $queue && self::FAMILIES[ $fam ][1] ) {
			self::queue( $c, $ip );
		}
		return 'unknown';
	}

	/**
	 * Host name of an address, from the names WordPress looked up in the background ('' when not looked up yet).
	 *
	 * @param string $ip Address.
	 * @param array  $c  Config.
	 * @return string
	 */
	private static function host_name( $ip, array $c ) {
		$seen = self::rdns( $c );
		if ( isset( $seen[ $ip ] ) && is_array( $seen[ $ip ] ) && isset( $seen[ $ip ][2] ) ) {
			return strtolower( (string) $seen[ $ip ][2] );
		}
		if ( null !== self::$req && 'off' !== $c['mode'] ) {
			self::queue( $c, $ip );
		}
		return '';
	}

	/**
	 * The names WordPress looked up: address => array( family or '', until, host name ).
	 *
	 * @param array $c Config.
	 * @return array
	 */
	private static function rdns( array $c ) {
		if ( ! isset( self::$files['rdns'] ) ) {
			$f                   = (string) $c['data'] . '/rdns.php';
			self::$files['rdns'] = '' !== (string) $c['data'] && is_file( $f ) ? self::read( $f ) : array();
		}
		return self::$files['rdns'];
	}

	/**
	 * Put an address in line for WordPress to look up its name (a short list, written at most once per request).
	 *
	 * @param array  $c  Config.
	 * @param string $ip Address.
	 */
	private static function queue( array $c, $ip ) {
		$f = (string) $c['data'] . '/rdns-queue.php';
		if ( '' === (string) $c['data'] || '' === (string) $ip || isset( self::$files['queued'] ) || ! is_file( $f ) || filesize( $f ) > 16384 ) {
			return;
		}
		self::$files['queued'] = true;
		file_put_contents( $f, $ip . "\n", FILE_APPEND | LOCK_EX );
	}

	/**
	 * The admin cookie: a for an administrator (nothing is checked), e for an editor (the rules on what they send
	 * are skipped), '' for anybody else. It is made with the site's firewall secret and tied to the WordPress
	 * sign-in cookie, so it cannot be made up or carried to another sign-in.
	 *
	 * @param array $req Request.
	 * @param array $c   Config.
	 * @return string
	 */
	public static function level( array $req, array $c ) {
		$name = (string) $c['admin_cookie'];
		$wp   = (string) $c['logged_in'];
		if ( '' === $name || '' === $wp || '' === (string) $c['secret'] || empty( $req['cookies'][ $name ] ) || empty( $req['cookies'][ $wp ] ) ) {
			return '';
		}
		$p = explode( '|', (string) $req['cookies'][ $name ] );
		if ( 4 !== count( $p ) || (int) $p[1] < time() || ! in_array( $p[2], array( 'a', 'e' ), true ) ) {
			return '';
		}
		return hash_equals( self::cookie_mac( $p[0], $p[1], $p[2], (string) $req['cookies'][ $wp ], (string) $c['secret'] ), $p[3] ) ? $p[2] : '';
	}

	/**
	 * The proof part of the admin cookie.
	 *
	 * @param string $uid       User id.
	 * @param string $exp       Expiry time.
	 * @param string $lvl       a or e.
	 * @param string $logged_in The WordPress sign-in cookie value.
	 * @param string $secret    Firewall secret.
	 * @return string
	 */
	public static function cookie_mac( $uid, $exp, $lvl, $logged_in, $secret ) {
		return hash_hmac( 'sha256', $uid . '|' . $exp . '|' . $lvl . '|' . hash( 'sha256', $logged_in ), $secret );
	}

	/**
	 * The rules in force: the ones that come with the plugin.
	 *
	 * @param array $c Config.
	 * @return array
	 */
	public static function rules( array $c ) {
		if ( ! class_exists( 'DoctorX_Hardening_Firewall_Rules', false ) ) {
			$f = __DIR__ . '/rules.php';
			if ( ! is_file( $f ) ) {
				return array();
			}
			require_once $f;
		}
		unset( $c );
		return DoctorX_Hardening_Firewall_Rules::all();
	}

	/**
	 * The first rule a request meets.
	 *
	 * @param array  $req   Request.
	 * @param array  $rules Rules.
	 * @param array  $c     Config.
	 * @param string $level Admin cookie level ('e' skips the rules on what the visitor sent).
	 * @return array|null array( rule, where it was found ).
	 */
	public static function rule_hit( array $req, array $rules, array $c, $level ) {
		$off = isset( $c['rules_off'] ) ? (array) $c['rules_off'] : array();
		foreach ( $rules as $r ) {
			if ( ! is_array( $r ) || empty( $r['on'] ) || empty( $r['id'] ) || isset( $off[ $r['id'] ] ) || empty( $r['pat'] ) ) {
				continue;
			}
			$look = (array) $r['look'];
			if ( '' !== (string) $level && self::is_body( $look ) ) {
				continue;
			}
			$in = self::match_any( $req, $look, (string) $r['pat'] );
			if ( '' === $in ) {
				continue;
			}
			foreach ( ( isset( $r['and'] ) ? (array) $r['and'] : array() ) as $t => $p ) {
				if ( '' === self::match_any( $req, array( $t ), (string) $p ) ) {
					continue 2;
				}
			}
			foreach ( ( isset( $r['not'] ) ? (array) $r['not'] : array() ) as $t => $p ) {
				if ( '' !== self::match_any( $req, array( $t ), (string) $p ) ) {
					continue 2;
				}
			}
			return array( $r, $in );
		}
		return null;
	}

	/**
	 * Whether a rule looks at what the visitor sent.
	 *
	 * @param array $look Places.
	 * @return bool
	 */
	private static function is_body( array $look ) {
		foreach ( $look as $t ) {
			if ( in_array( $t, self::BODY, true ) || 0 === strpos( (string) $t, 'arg:' ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Where in the request a pattern is found.
	 *
	 * @param array  $req     Request.
	 * @param array  $targets Places to look.
	 * @param string $pat     Pattern.
	 * @return string The place (and the field name), or '' when it is not found.
	 */
	public static function match_any( array $req, array $targets, $pat ) {
		foreach ( $targets as $t ) {
			foreach ( self::values( $req, (string) $t ) as $one ) {
				if ( 1 === preg_match( $pat, $one[1] ) ) {
					return '' === $one[0] ? (string) $t : $t . ': ' . substr( $one[0], 0, 60 );
				}
			}
		}
		return '';
	}

	/**
	 * The values at one place of a request.
	 *
	 * @param array  $req Request.
	 * @param string $t   Place.
	 * @return array array( field name, value ) pairs.
	 */
	private static function values( array $req, $t ) {
		switch ( $t ) {
			case 'path':
			case 'query':
			case 'uri':
			case 'ua':
			case 'ref':
			case 'host':
			case 'method':
			case 'ctype':
				return array( array( '', (string) $req[ $t ] ) );
			case 'args':
				$out = array();
				foreach ( $req['args'] as $a ) {
					$out[] = $a;
					if ( false !== strpos( $a[1], '%' ) ) {
						$out[] = array( $a[0], rawurldecode( $a[1] ) );
					}
				}
				return $out;
			case 'names':
				return array_map(
					static function ( $n ) {
						return array( '', (string) $n );
					},
					$req['names']
				);
			case 'files':
				return array_map(
					static function ( $f ) {
						return array( '', $f[0] );
					},
					$req['files']
				);
			case 'filebody':
				$out = array();
				foreach ( $req['files'] as $f ) {
					if ( '' !== $f[1] && is_file( $f[1] ) ) {
						$out[] = array( $f[0], (string) file_get_contents( $f[1], false, null, 0, 65536 ) );
					}
				}
				return $out;
			case 'cookies':
				$out = array();
				foreach ( $req['cookies'] as $k => $v ) {
					$out[] = array( (string) $k, $v );
				}
				return $out;
			case 'headers':
				$out = array();
				foreach ( array( 'user-agent', 'referer', 'x-forwarded-for', 'x-original-url', 'x-rewrite-url', 'x-forwarded-host', 'accept-language', 'x-real-ip', 'client-ip' ) as $h ) {
					if ( isset( $req['h'][ $h ] ) ) {
						$out[] = array( $h, $req['h'][ $h ] );
					}
				}
				return $out;
		}
		if ( 0 === strpos( $t, 'header:' ) ) {
			$h = strtolower( substr( $t, 7 ) );
			return isset( $req['h'][ $h ] ) ? array( array( '', $req['h'][ $h ] ) ) : array();
		}
		if ( 0 === strpos( $t, 'arg:' ) ) {
			$n = substr( $t, 4 );
			return isset( $req['top'][ $n ] ) ? array_map(
				static function ( $v ) {
					return array( '', (string) $v );
				},
				$req['top'][ $n ]
			) : array();
		}
		return array();
	}

	/**
	 * Carry out a decision: note it, then refuse or slow down when that is what was decided.
	 *
	 * @param array $d   Decision.
	 * @param array $req Request.
	 * @param array $c   Config.
	 */
	public static function act( array $d, array $req, array $c ) {
		$once = in_array( $d['why'], array( 'auto', 'probe-ban', 'drop', 'ip', 'country', 'ua', 'ref', 'host' ), true );
		if ( 'pass' === $d['act'] || 'would' === $d['act'] ) {
			if ( '' === $d['never'] && '' === $d['level'] ) {
				$lim  = (array) $c['limits'];
				$four = $d['crawly'] ? 'c4' : 'h4';
				if ( isset( $lim[ $four ][1] ) && 'off' !== $lim[ $four ][1] ) {
					register_shutdown_function( array( __CLASS__, 'after' ) );
				}
			}
			if ( 'would' === $d['act'] && ( ! $once || self::first_this_minute( $c, $d ) ) ) {
				self::note( $d, $req, $c );
			}
			return;
		}
		if ( $d['auto'] > 0 ) {
			self::block_auto( $c, $d['key'], time() + $d['auto'], $d['what'] );
		}
		if ( empty( $d['quiet'] ) && ( ! $once || self::first_this_minute( $c, $d ) ) ) {
			self::note( $d, $req, $c );
		}
		if ( 'block' === $d['act'] && in_array( $d['why'], self::ATTACKS, true ) ) {
			self::burst( $c );
		}
		self::page( 'throttle' === $d['act'] ? 503 : 403, (int) $d['ref'] );
	}

	/**
	 * A finding made later, inside WordPress, for a request the engine let through (a country known only from the
	 * city database): refused or noted the same way as the engine's own findings.
	 *
	 * @param string $why  Reason.
	 * @param string $what Plain words.
	 * @param string $cc   Country code.
	 */
	public static function late( $why, $what, $cc ) {
		$c   = self::$config;
		$req = self::$req;
		$d   = self::$verdict;
		if ( ! is_array( $c ) || ! is_array( $req ) || ! is_array( $d ) || ! isset( $d['act'] ) || 'pass' !== $d['act'] || '' !== (string) $d['level'] ) {
			return;
		}
		$d['cc']       = (string) $cc;
		$out           = self::hit( $d, $c, $why, '', $what, 0 );
		self::$verdict = $out;
		if ( self::first_this_minute( $c, $out ) ) {
			self::note( $out, $req, $c );
		}
		if ( 'block' === $out['act'] ) {
			self::page( 403, (int) $out['ref'] );
		}
	}

	/**
	 * After WordPress has answered: count a "not found" answer against the limits.
	 */
	public static function after() {
		try {
			$c   = self::$config;
			$req = self::$req;
			$d   = self::$verdict;
			if ( ! is_array( $c ) || ! is_array( $req ) || ! is_array( $d ) || 404 !== http_response_code() ) {
				return;
			}
			foreach ( (array) $c['allowed404'] as $re ) {
				if ( is_string( $re ) && 1 === preg_match( $re, $req['path'] ) ) {
					return;
				}
			}
			if ( 1 === preg_match( self::PAGE_FILES, $req['path'] ) ) {
				return;
			}
			$four = $d['crawly'] ? 'c4' : 'h4';
			$lim  = $c['limits'][ $four ];
			$n    = self::bump( $c, $d['key'], array( $four ), array() );
			if ( ! is_array( $n ) || ! isset( $n[ $four ] ) || $n[ $four ] !== (int) $lim[0] + 1 ) {
				return;
			}
			$words = $d['crawly'] ? '"not found" answers to a crawler' : '"not found" answers to a visitor';
			$block = 'block' === $lim[1];
			$out   = self::hit( $d, $c, 'rate-' . $four, '', 'More than ' . (int) $lim[0] . ' ' . $words . ' in a minute', $block ? (int) $c['block_secs'] : 0, $block ? 'block' : 'throttle' );
			if ( $out['auto'] > 0 ) {
				self::block_auto( $c, $d['key'], time() + $out['auto'], $out['what'] );
			}
			self::note( $out, $req, $c );
		} catch ( Throwable $e ) {
			return;
		}
	}

	/**
	 * Send the refusal page and stop. It says no rule and no detail, only a reference number.
	 *
	 * @param int $status 403 refused, or 503 slowed down.
	 * @param int $ref    Reference number.
	 */
	public static function page( $status, $ref ) {
		$status = 503 === (int) $status ? 503 : 403;
		if ( ! headers_sent() ) {
			http_response_code( $status );
			header( 'Content-Type: text/html; charset=utf-8' );
			header( 'Cache-Control: no-store, no-cache, must-revalidate, max-age=0' );
			header( 'X-Robots-Tag: noindex, nofollow' );
			if ( 503 === $status ) {
				header( 'Retry-After: 60' );
			}
		}
		echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex, nofollow">';
		if ( 503 === $status ) {
			echo '<title>Please Wait a Minute</title></head><body style="font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#1d2327;max-width:36em;margin:3em auto;padding:0 1em"><h1 style="font-size:1.5em">Please Wait a Minute</h1><p>This website received too many requests from your address in a short time.</p><p>Please wait a minute, then try again.</p></body></html>';
		} else {
			echo '<title>Request Refused</title></head><body style="font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#1d2327;max-width:36em;margin:3em auto;padding:0 1em"><h1 style="font-size:1.5em">Request Refused</h1><p>This website refused this request to keep the site safe.</p><p>If you think this is a mistake, write to the owner of this website and give them this reference number: <strong>' . (int) $ref . '</strong></p></body></html>';
		}
		exit;
	}

	/**
	 * Write one line to the blocked-request log: no body, no cookie, no password, and query values that look secret
	 * are removed.
	 *
	 * @param array $d   Decision.
	 * @param array $req Request.
	 * @param array $c   Config.
	 */
	public static function note( array $d, array $req, array $c ) {
		$f = (string) $c['data'] . '/log.php';
		if ( '' === (string) $c['data'] || ! is_file( $f ) || filesize( $f ) > (int) $c['log_max'] ) {
			return;
		}
		$row = array(
			't'   => time(),
			'ip'  => (string) $d['ip'],
			'cc'  => (string) $d['cc'],
			'm'   => substr( preg_replace( '/[^A-Z]/', '', $req['method'] ), 0, 10 ),
			'p'   => self::clean_path( $req ),
			'why' => (string) $d['why'],
			'r'   => (string) $d['rule'],
			'w'   => substr( (string) $d['what'], 0, 200 ),
			'in'  => substr( (string) $d['in'], 0, 80 ),
			'a'   => (string) $d['act'],
			'n'   => (string) $d['never'],
			'ua'  => substr( (string) preg_replace( '/[\x00-\x1f\x7f]+/', ' ', $req['ua'] ), 0, 160 ),
			'id'  => (int) $d['ref'],
			'h'   => null === self::$how ? 'wp' : (string) self::$how,
		);
		$line = json_encode( $row, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE );
		if ( is_string( $line ) ) {
			file_put_contents( $f, $line . "\n", FILE_APPEND | LOCK_EX );
		}
	}

	/**
	 * The path and query of a request for the log, with values that look secret removed.
	 *
	 * @param array $req Request.
	 * @return string
	 */
	public static function clean_path( array $req ) {
		$path = substr( (string) preg_replace( '/[\x00-\x1f\x7f]+/', '', $req['praw'] ), 0, 300 );
		if ( '' === $req['qraw'] ) {
			return $path;
		}
		$out = array();
		foreach ( explode( '&', $req['qraw'] ) as $pair ) {
			$kv = explode( '=', $pair, 2 );
			if ( isset( $kv[1] ) && ( preg_match( self::SECRET_KEYS, rawurldecode( $kv[0] ) ) || preg_match( '/^[A-Za-z0-9_\-.%]{24,}$/', $kv[1] ) ) ) {
				$kv[1] = 'removed';
			}
			$out[] = implode( '=', $kv );
		}
		return $path . '?' . substr( (string) preg_replace( '/[\x00-\x1f\x7f]+/', '', implode( '&', $out ) ), 0, 300 );
	}

	/**
	 * Address-wide refusals are written down once a minute per address, not once per request.
	 *
	 * @param array $c Config.
	 * @param array $d Decision.
	 * @return bool
	 */
	private static function first_this_minute( array $c, array $d ) {
		$m = (string) intdiv( time(), 60 );
		if ( self::apcu( $c ) ) {
			return (bool) apcu_add( self::apcu_name( $c, 'l_' . $d['key'] . '_' . $m ), 1, 70 );
		}
		$first = self::with_bucket(
			$c,
			$d['key'],
			static function ( array $b ) use ( $d, $m ) {
				if ( isset( $b['l'][ $d['key'] ] ) && (string) $b['l'][ $d['key'] ] === $m ) {
					return array( null, 'seen' );
				}
				$b['l'][ $d['key'] ] = $m;
				return array( $b, 'first' );
			}
		);
		return 'seen' !== $first;
	}

	/**
	 * Count attacks refused for the burst alert (WordPress sends the alert in the background).
	 *
	 * @param array $c Config.
	 */
	private static function burst( array $c ) {
		$f = (string) $c['data'] . '/burst.php';
		if ( '' === (string) $c['data'] || ! is_file( $f ) ) {
			return;
		}
		$limit = (array) $c['burst'];
		$n     = isset( $limit[0] ) ? (int) $limit[0] : 100;
		$secs  = isset( $limit[1] ) ? max( 60, (int) $limit[1] ) : 600;
		self::locked(
			$f,
			static function ( array $b ) use ( $n, $secs ) {
				$m      = intdiv( time(), 60 );
				$counts = isset( $b['m'] ) && is_array( $b['m'] ) ? $b['m'] : array();
				foreach ( array_keys( $counts ) as $k ) {
					if ( (int) $k <= $m - intdiv( $secs, 60 ) ) {
						unset( $counts[ $k ] );
					}
				}
				$counts[ $m ] = ( isset( $counts[ $m ] ) ? (int) $counts[ $m ] : 0 ) + 1;
				$b['m']       = $counts;
				if ( array_sum( $counts ) >= $n && ( empty( $b['fire'] ) || (int) $b['fire'] < time() - $secs ) ) {
					$b['fire'] = time();
					$b['n']    = array_sum( $counts );
				}
				return array( $b, true );
			}
		);
	}

	/**
	 * Is APCu there to count in (shared memory, so no file is written)?
	 *
	 * @param array $c Config.
	 * @return bool
	 */
	private static function apcu( array $c ) {
		return ! empty( $c['apcu'] ) && function_exists( 'apcu_enabled' ) && function_exists( 'apcu_inc' ) && apcu_enabled();
	}

	/**
	 * A name in APCu that is this site's own.
	 *
	 * @param array  $c    Config.
	 * @param string $name Name.
	 * @return string
	 */
	private static function apcu_name( array $c, $name ) {
		return 'drxh_fw_' . substr( hash( 'sha256', (string) $c['secret'] ), 0, 10 ) . '_' . $name;
	}

	/**
	 * Add one to some counts of an address for this minute and read others.
	 *
	 * @param array  $c    Config.
	 * @param string $key  Address key.
	 * @param array  $add  Counts to add one to.
	 * @param array  $read Counts only read.
	 * @return array|null name => count.
	 */
	public static function bump( array $c, $key, array $add, array $read ) {
		$m = intdiv( time(), 60 );
		if ( self::apcu( $c ) ) {
			$out = array();
			foreach ( $add as $k ) {
				$name = self::apcu_name( $c, $k . '_' . $key . '_' . $m );
				apcu_add( $name, 0, 130 );
				$n = apcu_inc( $name );
				if ( false === $n ) {
					$out = null;
					break;
				}
				$out[ $k ] = (int) $n;
			}
			if ( is_array( $out ) ) {
				foreach ( $read as $k ) {
					$out[ $k ] = (int) apcu_fetch( self::apcu_name( $c, $k . '_' . $key . '_' . $m ) );
				}
				return $out;
			}
		}
		$got = self::with_bucket(
			$c,
			$key,
			static function ( array $b ) use ( $key, $add, $read, $m ) {
				$row = isset( $b['c'][ $key ] ) && is_array( $b['c'][ $key ] ) && isset( $b['c'][ $key ]['m'] ) && (int) $b['c'][ $key ]['m'] === $m ? $b['c'][ $key ] : array( 'm' => $m );
				$out = array();
				foreach ( $add as $k ) {
					$row[ $k ] = ( isset( $row[ $k ] ) ? (int) $row[ $k ] : 0 ) + 1;
					$out[ $k ] = $row[ $k ];
				}
				foreach ( $read as $k ) {
					$out[ $k ] = isset( $row[ $k ] ) ? (int) $row[ $k ] : 0;
				}
				if ( ! $add ) {
					return array( null, $out );
				}
				unset( $b['c'][ $key ] );
				$b['c'][ $key ] = $row;
				return array( $b, $out );
			}
		);
		return is_array( $got ) ? $got : null;
	}

	/**
	 * Block an address automatically until a moment (a banned address, a bad form, a limit set to block).
	 *
	 * @param array  $c     Config.
	 * @param string $key   Address key.
	 * @param int    $until Unix time.
	 * @param string $why   Plain words.
	 */
	public static function block_auto( array $c, $key, $until, $why ) {
		if ( '' === (string) $key ) {
			return;
		}
		self::with_bucket(
			$c,
			$key,
			static function ( array $b ) use ( $key, $until, $why ) {
				$b['b'][ $key ] = array( (int) $until, substr( (string) $why, 0, 200 ), time() );
				return array( $b, true );
			}
		);
	}

	/**
	 * The automatic block of an address that is in force, if any.
	 *
	 * @param array  $c   Config.
	 * @param string $key Address key.
	 * @return array|null array( until, why, at ).
	 */
	public static function auto_block( array $c, $key ) {
		$f = self::bucket_file( $c, $key );
		if ( '' === $f || ! is_file( $f ) ) {
			return null;
		}
		$b = self::read( $f );
		if ( isset( $b['b'][ $key ][0] ) && (int) $b['b'][ $key ][0] > time() ) {
			return array_values( (array) $b['b'][ $key ] );
		}
		return null;
	}

	/**
	 * Every automatic block in force.
	 *
	 * @param array $c Config.
	 * @return array key => array( until, why, at ).
	 */
	public static function auto_blocks( array $c ) {
		$out = array();
		for ( $i = 0; $i < self::BUCKETS; $i++ ) {
			$f = (string) $c['data'] . '/b/' . sprintf( '%02d', $i ) . '.php';
			if ( '' === (string) $c['data'] || ! is_file( $f ) ) {
				continue;
			}
			$b = self::read( $f );
			foreach ( ( isset( $b['b'] ) && is_array( $b['b'] ) ? $b['b'] : array() ) as $k => $one ) {
				if ( is_array( $one ) && isset( $one[0] ) && (int) $one[0] > time() ) {
					$out[ (string) $k ] = array_values( $one );
				}
			}
		}
		return $out;
	}

	/**
	 * Lift the automatic block of an address and forget its counts.
	 *
	 * @param array  $c   Config.
	 * @param string $key Address key.
	 * @return bool Whether there was one.
	 */
	public static function unblock_auto( array $c, $key ) {
		$f = self::bucket_file( $c, $key );
		if ( '' === $f || ! is_file( $f ) ) {
			return false;
		}
		return true === self::with_bucket(
			$c,
			$key,
			static function ( array $b ) use ( $key ) {
				$had = isset( $b['b'][ $key ] );
				unset( $b['b'][ $key ], $b['c'][ $key ] );
				return array( $b, $had );
			}
		);
	}

	/**
	 * The bucket file of an address key.
	 *
	 * @param array  $c   Config.
	 * @param string $key Address key.
	 * @return string
	 */
	private static function bucket_file( array $c, $key ) {
		if ( '' === (string) $c['data'] ) {
			return '';
		}
		return (string) $c['data'] . '/b/' . sprintf( '%02d', abs( crc32( (string) $key ) ) % self::BUCKETS ) . '.php';
	}

	/**
	 * Change the bucket file of an address under a lock, dropping what is old.
	 *
	 * @param array    $c   Config.
	 * @param string   $key Address key.
	 * @param callable $fn  Gets the bucket, returns array( new bucket or null for no change, result ).
	 * @return mixed The result, or false when the file could not be used.
	 */
	private static function with_bucket( array $c, $key, $fn ) {
		$f = self::bucket_file( $c, $key );
		if ( '' === $f || ! is_dir( dirname( $f ) ) ) {
			return false;
		}
		return self::locked(
			$f,
			static function ( array $b ) use ( $fn ) {
				$r = $fn( $b );
				if ( ! is_array( $r[0] ) ) {
					return $r;
				}
				$b   = $r[0];
				$now = time();
				$m   = intdiv( $now, 60 );
				foreach ( array( 'c', 'b', 'l' ) as $part ) {
					$b[ $part ] = isset( $b[ $part ] ) && is_array( $b[ $part ] ) ? $b[ $part ] : array();
				}
				foreach ( $b['c'] as $k => $row ) {
					if ( ! is_array( $row ) || ! isset( $row['m'] ) || (int) $row['m'] < $m - 1 ) {
						unset( $b['c'][ $k ] );
					}
				}
				foreach ( $b['b'] as $k => $one ) {
					if ( ! is_array( $one ) || ! isset( $one[0] ) || (int) $one[0] <= $now ) {
						unset( $b['b'][ $k ] );
					}
				}
				foreach ( $b['l'] as $k => $one ) {
					if ( (int) $one < $m ) {
						unset( $b['l'][ $k ] );
					}
				}
				if ( count( $b['c'] ) > 3000 ) {
					$b['c'] = array_slice( $b['c'], -3000, null, true );
				}
				if ( count( $b['b'] ) > 5000 ) {
					$b['b'] = array_slice( $b['b'], -5000, null, true );
				}
				return array( $b, $r[1] );
			}
		);
	}

	/**
	 * Read, change and write one small data file under an exclusive lock.
	 *
	 * @param string   $f  Path.
	 * @param callable $fn Gets the data, returns array( new data or null for no change, result ).
	 * @return mixed The result, or false when the file could not be used.
	 */
	private static function locked( $f, $fn ) {
		try {
			$h = new SplFileObject( $f, 'c+' );
		} catch ( Throwable $e ) {
			return false;
		}
		if ( ! $h->flock( LOCK_EX ) ) {
			return false;
		}
		$raw = '';
		$h->rewind();
		while ( ! $h->eof() ) {
			$raw .= (string) $h->fgets();
		}
		$r    = $fn( self::parse( $raw ) );
		$json = is_array( $r ) && is_array( $r[0] ) ? json_encode( $r[0], JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE ) : false;
		if ( is_string( $json ) ) { // Data that cannot be written leaves the file as it was, never empty.
			$h->rewind();
			$h->ftruncate( 0 );
			$h->fwrite( self::HEAD . $json );
			$h->fflush();
		}
		$h->flock( LOCK_UN );
		$h = null;
		return is_array( $r ) ? $r[1] : false;
	}

	/**
	 * Read one small data file under a shared lock.
	 *
	 * @param string $f Path.
	 * @return array
	 */
	public static function read( $f ) {
		try {
			$h = new SplFileObject( $f, 'r' );
		} catch ( Throwable $e ) {
			return array();
		}
		$h->flock( LOCK_SH );
		$raw = '';
		while ( ! $h->eof() ) {
			$raw .= (string) $h->fgets();
		}
		$h->flock( LOCK_UN );
		$h = null;
		return self::parse( $raw );
	}

	/**
	 * A data file's JSON after its first line.
	 *
	 * @param string $raw File.
	 * @return array
	 */
	public static function parse( $raw ) {
		$raw = (string) $raw;
		if ( 0 === strpos( $raw, self::HEAD ) ) {
			$raw = substr( $raw, strlen( self::HEAD ) );
		}
		$b = '' === trim( $raw ) ? array() : json_decode( $raw, true );
		return is_array( $b ) ? $b : array();
	}

	/**
	 * Never refused, only noted: no address or not a public one, the server itself, a Cloudflare edge on a site behind
	 * Cloudflare, and the trusted list. The same as DoctorX_Hardening_Guard::never_paused(), without WordPress.
	 *
	 * @param string $ip Address.
	 * @param array  $c  Config.
	 * @return bool
	 */
	public static function never( $ip, array $c ) {
		$one = self::plain( $ip );
		$ip  = '' !== $one ? $one : (string) $ip;
		if ( '' === $ip || false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) || ( ! empty( $c['cf'] ) && self::in_list( $ip, (string) $c['edges'] ) ) ) {
			return true;
		}
		return self::in_list( $ip, (string) $c['never'] ) || self::in_list( $ip, (string) $c['server'] );
	}

	/**
	 * The visitor's address, read the way DoctorX_Hardening_Guard::ip() reads it, from the settings in the config.
	 *
	 * @param array $s Server values.
	 * @param array $o real_ip, proxy_cf, header, proxies, cf_ranges.
	 * @return string
	 */
	public static function ip( array $s, array $o ) {
		$remote = isset( $s['REMOTE_ADDR'] ) ? self::plain( self::text( $s['REMOTE_ADDR'] ), false ) : '';
		$header = isset( $o['header'] ) ? (string) $o['header'] : '';
		$own    = isset( $o['proxies'] ) ? (string) $o['proxies'] : '';
		$list   = $own;
		if ( ! empty( $o['real_ip'] ) && ! empty( $o['proxy_cf'] ) && '' !== $remote ) {
			$cf = isset( $o['cf_ranges'] ) ? (string) $o['cf_ranges'] : '';
			if ( self::in_list( $remote, $cf ) ) {
				$one = isset( $s['HTTP_CF_CONNECTING_IP'] ) ? self::plain( self::text( $s['HTTP_CF_CONNECTING_IP'] ) ) : '';
				return '' !== $one ? $one : $remote;
			}
			$list .= "\n" . $cf;
		}
		if ( '' === $remote || '' === $header || ! in_array( $header, array( 'HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_TRUE_CLIENT_IP' ), true ) ) {
			return $remote;
		}
		if ( ! self::in_list( $remote, $own ) ) {
			return $remote;
		}
		$raw  = isset( $s[ $header ] ) ? self::text( $s[ $header ] ) : '';
		$hops = array_reverse( array_map( 'trim', explode( ',', $raw ) ) );
		foreach ( $hops as $hop ) {
			$hop = self::plain( $hop, true );
			if ( '' === $hop ) {
				return $remote;
			}
			if ( ! self::in_list( $hop, $list ) ) {
				return $hop;
			}
		}
		return $remote;
	}

	/**
	 * A header value cleaned the way sanitize_text_field() cleans it, enough for reading addresses.
	 *
	 * @param mixed $v Value.
	 * @return string
	 */
	private static function text( $v ) {
		if ( ! is_scalar( $v ) ) {
			return '';
		}
		$v = (string) $v;
		if ( '' === $v || ! preg_match( '//u', $v ) ) {
			return '';
		}
		$v = (string) preg_replace( '/<[^>]*>?/', '', $v );
		$v = (string) preg_replace( '/[\r\n\t ]+/', ' ', $v );
		$v = (string) preg_replace( '/%[a-f0-9]{2}/i', '', $v );
		return trim( $v );
	}

	/**
	 * One address, checked, without a port; an IPv4 address written the IPv6 way becomes plain IPv4. A copy of
	 * DoctorX_Hardening_Guard::plain().
	 *
	 * @param string $ip        Address.
	 * @param bool   $with_port Allow a port after it.
	 * @return string The address, or ''.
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
	 * Is an address in a list of addresses and ranges? A copy of DoctorX_Hardening_Guard::in_list().
	 *
	 * @param string $ip   Address.
	 * @param string $list Addresses and ranges.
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
			$one   = self::plain( $parts[0] );
			$net   = '' !== $one ? inet_pton( $one ) : false;
			if ( false === $net || strlen( $net ) !== strlen( $bin ) ) {
				continue;
			}
			$bits = isset( $parts[1] ) ? (int) $parts[1] - ( $one !== $parts[0] && 4 === strlen( $net ) && false !== strpos( $parts[0], ':' ) ? 96 : 0 ) : strlen( $bin ) * 8;
			if ( $bits < 0 ) {
				continue;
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
	 * The key an address is counted under: IPv6 by its /64. A copy of DoctorX_Hardening_Guard::key().
	 *
	 * @param string $ip Address.
	 * @return string
	 */
	public static function key( $ip ) {
		$ip  = (string) $ip;
		$one = self::plain( $ip );
		$ip  = '' !== $one ? $one : $ip;
		$bin = false !== filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ? inet_pton( $ip ) : false;
		if ( false === $bin || 16 !== strlen( $bin ) ) {
			return $ip;
		}
		return inet_ntop( substr( $bin, 0, 8 ) . str_repeat( "\0", 8 ) ) . '/64';
	}

	/**
	 * Is an address in a range list (v4: sorted array( start, end ) numbers; v6: array( hex prefix, bits ))? A
	 * binary search, the same as DoctorX_Hardening_Drop_List::has().
	 *
	 * @param string $ip   Address.
	 * @param array  $data v4, v6.
	 * @return bool
	 */
	public static function has( $ip, array $data ) {
		$ip = (string) $ip;
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return false;
		}
		$bin = inet_pton( $ip );
		if ( false === $bin ) {
			return false;
		}
		if ( 4 === strlen( $bin ) ) {
			$n  = (int) sprintf( '%u', ip2long( $ip ) );
			$v4 = isset( $data['v4'] ) && is_array( $data['v4'] ) ? $data['v4'] : array();
			$lo = 0;
			$hi = count( $v4 ) - 1;
			while ( $lo <= $hi ) {
				$mid = ( $lo + $hi ) >> 1;
				if ( $n < $v4[ $mid ][0] ) {
					$hi = $mid - 1;
				} elseif ( $n > $v4[ $mid ][1] ) {
					$lo = $mid + 1;
				} else {
					return true;
				}
			}
			return false;
		}
		foreach ( isset( $data['v6'] ) && is_array( $data['v6'] ) ? $data['v6'] : array() as $r ) {
			if ( is_array( $r ) && isset( $r[0], $r[1] ) && bin2hex( self::mask( $bin, (int) $r[1] ) ) === $r[0] ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * An address with all but its first bits set to zero.
	 *
	 * @param string $bin Address in binary.
	 * @param int    $len Bits kept.
	 * @return string
	 */
	public static function mask( $bin, $len ) {
		$out = '';
		$n   = strlen( $bin );
		for ( $i = 0; $i < $n; $i++ ) {
			$bits = max( 0, min( 8, $len - 8 * $i ) );
			$out .= chr( ord( $bin[ $i ] ) & ( 0xFF << ( 8 - $bits ) ) & 0xFF );
		}
		return $out;
	}
}
