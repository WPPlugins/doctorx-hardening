<?php
/**
 * Cloudflare edge rules (nothing happens until the owner saves a Cloudflare token of his own, and nothing is
 * changed at Cloudflare until he presses Apply on a difference he has read).
 *
 * The DoctorX rules, generated for each zone the token can see:
 *   1. block: scanner-only addresses (secret files, exploit kits, readme scans, path traversal and injection
 *      probes; xmlrpc.php when chosen) and a Google or Bing agent that Cloudflare itself does not verify;
 *   2. managed challenge: the sign-in page only (wp-login.php, and the hidden door when it is on);
 *   3. rate limit: more than 5 sign-in POSTs in 10 seconds from one address (the Free plan has one such rule:
 *      a zone that has another one already keeps it, and this one is skipped);
 *   4. (optional) block: a wider list of probe paths (.env, .git, phpMyAdmin, phpunit, .aws, cgi-bin).
 * Every rule is limited to the site's own host names and leaves alone: crawlers Cloudflare verifies
 * (cf.client.bot), /.well-known/, the addresses on the sign-in guard's trusted list, /wp-json/, admin-ajax.php,
 * admin-post.php, feeds, sitemaps, robots.txt. Nothing here touches Bot Fight Mode, caching or SEO settings.
 *
 * How a change is made: Preview (reads the zone, shows rule by rule what would be added, replaced or left) →
 * Apply (only the change that was previewed: if the zone changed in between, nothing is done and a new preview
 * is shown) → Undo (takes back only what the last Apply or Copy did: the DoctorX rules it added are removed, the
 * ones it changed are put back as they were; rules added or changed in Cloudflare's dashboard since are left
 * alone; three are kept).
 * Also: copy the DoctorX rules of one zone to another, forget a changed page at Cloudflare, and send the probe
 * ban list as IP access rules (managed challenge, pruned after their days).
 * Trusted addresses on every zone (0.9.0): one more DoctorX rule, first in each zone the owner ticks, that lets the
 * trusted addresses past the zone's other custom rules, its rate limits and its managed rules. Preview and Apply as
 * above, one difference per zone. A zone that is not ticked is not read or changed. With "follow" ticked, a trusted
 * host name's new address takes the old one's place by itself in that rule and in the trusted addresses the other
 * DoctorX rules leave out, on the ticked zones and this site's own zone when its DoctorX rules are managed here, and
 * nothing else of the zone changes. With it not ticked, the screen lists the DoctorX rules that still hold an old
 * address, with Preview and Apply.
 *
 * The token is sealed with the site's own security keys (never shown again, never sent anywhere but
 * api.cloudflare.com, never written to a log or a message). The permissions it needs are listed on the screen.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Cloudflare {

	const OPTION = 'doctorx_hardening_cf';
	const API    = 'https://api.cloudflare.com/client/v4';
	const MARK   = 'DoctorX:';

	const T_BLOCK = 'DoctorX: block scanner probes and unverified Google/Bing agents';
	const T_CHAL  = 'DoctorX: challenge the sign-in page';
	const T_RATE  = 'DoctorX: rate limit sign-in posts';
	const T_PROBE = 'DoctorX: block probe paths (.env, .git, phpMyAdmin, phpunit, .aws, cgi-bin)';
	const T_OFFICE = 'DoctorX: let the trusted addresses through';

	/** The zones the last office_follow() could not read or change (zone id => true): asked again later. */
	public static $refused = array();

	/** The zones the last office_follow() changed (zone id => true). */
	public static $changed = array();

	/** The two kinds of rule DoctorX reads on a zone (kind => phase). */
	const KINDS = array(
		'custom' => 'http_request_firewall_custom',
		'rate'   => 'http_ratelimit',
	);

	/** The DoctorX rules that leave the trusted addresses out (title => phase). The trusted-address rule is apart. */
	const EXCEPT = array(
		self::T_BLOCK => 'custom',
		self::T_CHAL  => 'custom',
		self::T_PROBE => 'custom',
		self::T_RATE  => 'rate',
	);

	/* ------------------------------------------------------------------ the token */

	private static function key() {
		return sodium_crypto_generichash( wp_salt( 'auth' ) . '|doctorx-hardening-cloudflare', '', SODIUM_CRYPTO_SECRETBOX_KEYBYTES );
	}

	public static function store() {
		$s = get_option( self::OPTION, array() );
		return is_array( $s ) ? $s : array();
	}

	private static function save_store( array $s ) {
		update_option( self::OPTION, $s, false );
	}

	/** Seal and keep a token ('' forgets it, with every zone and undo kept). */
	public static function set_token( $plain ) {
		$plain = trim( (string) $plain );
		if ( '' === $plain ) {
			delete_option( self::OPTION );
			return;
		}
		$nonce = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
		$s     = self::store();
		$s['token'] = 'enc:v1:' . base64_encode( $nonce . sodium_crypto_secretbox( $plain, $nonce, self::key() ) );
		unset( $s['zones'], $s['refused'] ); // A new token is asked at once.
		self::save_store( $s );
	}

	/** The token, or '' (none, or it cannot be opened after the site's keys changed). */
	public static function token() {
		$s   = self::store();
		$enc = isset( $s['token'] ) ? (string) $s['token'] : '';
		if ( 0 !== strpos( $enc, 'enc:v1:' ) ) {
			return '';
		}
		$raw = base64_decode( substr( $enc, 7 ), true );
		if ( false === $raw || strlen( $raw ) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ) {
			return '';
		}
		$plain = sodium_crypto_secretbox_open( substr( $raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), substr( $raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), self::key() );
		return false === $plain ? '' : $plain;
	}

	public static function connected() {
		return '' !== self::token();
	}

	/* ------------------------------------------------------------------ talking to Cloudflare */

	/**
	 * One call. Never says the token, whatever goes wrong.
	 *
	 * @param string     $method GET, POST, PUT, PATCH, DELETE.
	 * @param string     $path   Below /client/v4.
	 * @param array|null $body   JSON body.
	 * @return array success (bool), result, errors (string), status (int), missing (bool: "no such entrypoint").
	 */
	public static function api( $method, $path, $body = null ) {
		$token = self::token();
		if ( '' === $token ) {
			return array( 'success' => false, 'result' => null, 'errors' => __( 'No Cloudflare token is saved.', 'doctorx-hardening' ), 'status' => 0, 'missing' => false );
		}
		// A staging copy or a demonstration (set up not to send) never changes the live site's Cloudflare zone.
		if ( class_exists( 'DoctorX_Hardening_Activity_Forward' ) && ! DoctorX_Hardening_Activity_Forward::may_send() ) {
			return array( 'success' => false, 'result' => null, 'errors' => __( 'This website is set up not to send to outside services (DOCTORX_HARDENING_MAY_CONNECT), so Cloudflare was not asked.', 'doctorx-hardening' ), 'status' => 0, 'missing' => false );
		}
		$args = array(
			'method'      => $method,
			'timeout'     => 20,
			'redirection' => 0,
			'headers'     => array( 'Authorization' => 'Bearer ' . $token, 'Content-Type' => 'application/json' ),
		);
		if ( null !== $body ) {
			$args['body'] = wp_json_encode( $body );
		}
		$res = wp_remote_request( self::API . $path, $args );
		if ( is_wp_error( $res ) ) {
			return array( 'success' => false, 'result' => null, 'errors' => str_replace( $token, '…', $res->get_error_message() ), 'status' => 0, 'missing' => false );
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		$data = json_decode( (string) wp_remote_retrieve_body( $res ), true );
		$data = is_array( $data ) ? $data : array();
		$errs = array();
		foreach ( (array) ( $data['errors'] ?? array() ) as $e ) {
			$errs[] = is_array( $e ) ? (string) ( $e['message'] ?? '' ) : (string) $e;
		}
		$text = str_replace( $token, '…', implode( ' ', array_filter( $errs ) ) );
		return array(
			'success' => ! empty( $data['success'] ) && $code < 400,
			'result'  => $data['result'] ?? null,
			'errors'  => '' !== $text ? $text : ( $code >= 400 ? sprintf( 'HTTP %d', $code ) : '' ),
			'status'  => $code,
			'missing' => false !== stripos( $text, 'could not find entrypoint' ) || ( 404 === $code && false !== strpos( $path, '/entrypoint' ) ),
		);
	}

	/**
	 * The zones the token can see (name => id), kept until the token changes or "Look again" is pressed.
	 *
	 * @param bool $fresh Ask Cloudflare again.
	 * @return array|WP_Error
	 */
	public static function zones( $fresh = false ) {
		$s = self::store();
		if ( ! $fresh && isset( $s['zones'] ) && is_array( $s['zones'] ) ) {
			return $s['zones'];
		}
		$r = self::api( 'GET', '/zones?per_page=50&status=active' );
		if ( ! $r['success'] ) {
			return new WP_Error( 'drx_cf', $r['errors'] );
		}
		$zones = array();
		foreach ( (array) $r['result'] as $z ) {
			if ( isset( $z['name'], $z['id'] ) && preg_match( '/^[0-9a-f]{32}$/', (string) $z['id'] ) ) {
				$zones[ strtolower( (string) $z['name'] ) ] = (string) $z['id'];
			}
		}
		ksort( $zones );
		$s['zones'] = $zones;
		self::save_store( $s );
		return $zones;
	}

	/**
	 * The zone of this site (the longest zone name its host ends with), or ''.
	 *
	 * @return string Zone id.
	 */
	public static function site_zone() {
		$zones = self::zones();
		if ( is_wp_error( $zones ) ) {
			return '';
		}
		$host = strtolower( (string) wp_parse_url( (string) get_option( 'home' ), PHP_URL_HOST ) );
		$best = '';
		foreach ( $zones as $name => $id ) {
			if ( ( $host === $name || '.' . $name === substr( $host, -strlen( '.' . $name ) ) ) && strlen( $name ) > strlen( $best ) ) {
				$best = $name;
			}
		}
		return '' === $best ? '' : $zones[ $best ];
	}

	/* ------------------------------------------------------------------ the rules */

	/**
	 * A Cloudflare string literal.
	 *
	 * @param string $v Text.
	 * @return string
	 */
	private static function lit( $v ) {
		return '"' . str_replace( array( '\\', '"' ), array( '\\\\', '\\"' ), (string) $v ) . '"';
	}

	/** The addresses on the guard's trusted list that Cloudflare can read (addresses and ranges). */
	public static function office_set() {
		return DoctorX_Hardening_Guard::trusted_set();
	}

	/**
	 * The rules this site wants on a zone.
	 *
	 * @param array $opt hosts (string[]), xmlrpc (bool), probe2 (bool), rate (bool), office (string[], optional: the
	 *                   trusted addresses to leave out, instead of the trusted list as it is now).
	 * @return array custom (rules), rate (rule|null).
	 */
	public static function wanted( array $opt ) {
		$hosts = array_values( array_filter( array_map( 'strtolower', (array) ( $opt['hosts'] ?? array() ) ) ) );
		$scope = $hosts ? '(http.host in {' . implode( ' ', array_map( array( __CLASS__, 'lit' ), $hosts ) ) . '})' : '(true)';
		$office = isset( $opt['office'] ) ? array_values( array_map( 'strval', (array) $opt['office'] ) ) : self::office_set();
		$not_office = $office ? ' and not ip.src in {' . implode( ' ', $office ) . '}' : '';
		$keep  = ' and not cf.client.bot and not starts_with(lower(http.request.uri.path), "/.well-known/") and not starts_with(lower(http.request.uri.path), "/wp-json/")';
		$probes = array(
			'(lower(http.request.uri.path) contains "alfacgiapi")',
			'(lower(http.request.uri.path) contains "/alfa_data")',
			'(lower(http.request.uri.path) contains "/wp-content/plugins/apikey/")',
			'ends_with(lower(http.request.uri.path), ".env")',
			'ends_with(lower(http.request.uri.path), ".sql")',
			'ends_with(lower(http.request.uri.path), ".bak")',
			'(lower(http.request.uri.path) contains "wp-config.php.")',
			'(lower(http.request.uri.path) contains "/.git/")',
			'(starts_with(lower(http.request.uri.path), "/wp-content/") and ends_with(lower(http.request.uri.path), "/readme.txt"))',
			'(http.request.uri.query contains "../")',
			'(lower(http.request.uri.query) contains "..%2f")',
			'(lower(http.request.uri.query) contains "extractvalue")',
		);
		if ( ! empty( $opt['xmlrpc'] ) ) {
			array_unshift( $probes, '(http.request.uri.path eq "/xmlrpc.php")' );
		}
		$fake  = '((lower(http.user_agent) contains "googlebot" or lower(http.user_agent) contains "bingbot")' . $not_office . ')';
		$doors = array( '"/wp-login.php"' );
		if ( DoctorX_Hardening_Door::active() ) {
			$doors[] = self::lit( '/' . DoctorX_Hardening_Door::slug() . '/' );
			$doors[] = self::lit( '/' . DoctorX_Hardening_Door::slug() );
		}
		$door  = '(http.request.uri.path in {' . implode( ' ', $doors ) . '})';
		$rules = array(
			array(
				'description' => self::T_BLOCK,
				'expression'  => $scope . $keep . $not_office . ' and ((' . implode( ' or ', $probes ) . ') or ' . $fake . ')',
				'action'      => 'block',
				'enabled'     => true,
			),
			array(
				'description' => self::T_CHAL,
				'expression'  => $scope . ' and ' . $door . ' and not cf.client.bot' . $not_office,
				'action'      => 'managed_challenge',
				'enabled'     => true,
			),
		);
		if ( ! empty( $opt['probe2'] ) ) {
			$p2 = array();
			foreach ( array( '/.env', '/.git/', '/wp-config.php', '/phpmyadmin', '/vendor/phpunit', '/.aws', '/cgi-bin/' ) as $p ) {
				$p2[] = '(lower(http.request.uri.path) contains ' . self::lit( $p ) . ')';
			}
			$rules[] = array(
				'description' => self::T_PROBE,
				'expression'  => $scope . ' and (' . implode( ' or ', $p2 ) . ')' . $keep . $not_office,
				'action'      => 'block',
				'enabled'     => true,
			);
		}
		$rate = empty( $opt['rate'] ) ? null : array(
			'description' => self::T_RATE,
			'expression'  => $scope . ' and http.request.method eq "POST" and ' . $door . $not_office,
			'action'      => 'block',
			'enabled'     => true,
			'ratelimit'   => array( 'characteristics' => array( 'cf.colo.id', 'ip.src' ), 'period' => 10, 'requests_per_period' => 5, 'mitigation_timeout' => 10 ),
		);
		return array( 'custom' => $rules, 'rate' => $rate );
	}

	/**
	 * Read one phase's entrypoint of a zone.
	 *
	 * @return array ok (bool), set (array|null: the ruleset, null when the zone has none yet), errors.
	 */
	public static function phase( $zone_id, $phase ) {
		$r    = self::api( 'GET', '/zones/' . rawurlencode( $zone_id ) . '/rulesets/phases/' . rawurlencode( $phase ) . '/entrypoint' );
		$kind = array_search( $phase, self::KINDS, true );
		if ( false !== $kind ) {
			self::note_refusal( (string) $zone_id, $kind, $r );
		}
		if ( $r['success'] ) {
			return array( 'ok' => true, 'set' => is_array( $r['result'] ) ? $r['result'] : array( 'rules' => array() ), 'errors' => '', 'refused' => false );
		}
		if ( $r['missing'] ) {
			return array( 'ok' => true, 'set' => null, 'errors' => '', 'refused' => false );
		}
		return array( 'ok' => false, 'set' => null, 'errors' => $r['errors'], 'refused' => in_array( (int) $r['status'], array( 401, 403 ), true ) );
	}

	/**
	 * Cloudflare refused to let the token read a kind of rule of a zone (HTTP 401 or 403): note it, so that the reads
	 * DoctorX makes by itself wait (see waits()). An answer with the rules forgets the refusal.
	 *
	 * @param string $zid  Zone.
	 * @param string $kind custom or rate.
	 * @param array  $r    An api() answer.
	 */
	private static function note_refusal( $zid, $kind, array $r ) {
		$s   = self::store();
		$was = $s;
		if ( $r['success'] || $r['missing'] ) {
			unset( $s['refused'][ $zid ][ $kind ] );
		} elseif ( in_array( (int) $r['status'], array( 401, 403 ), true ) ) {
			$s['refused'][ $zid ][ $kind ] = array(
				'n'    => (int) ( $s['refused'][ $zid ][ $kind ]['n'] ?? 0 ) + 1,
				'at'   => time(),
				'code' => (int) $r['status'],
			);
		}
		if ( empty( $s['refused'][ $zid ] ) ) {
			unset( $s['refused'][ $zid ] );
		}
		if ( empty( $s['refused'] ) ) {
			unset( $s['refused'] );
		}
		if ( $s !== $was ) {
			self::save_store( $s );
		}
	}

	/**
	 * Until when the reads DoctorX makes by itself leave a kind of rule of a zone alone after a refusal: an hour, and a
	 * day after three refusals in a row. A save of the token or of the ticks, or the owner's Preview, asks at once.
	 *
	 * @param string $zid  Zone.
	 * @param string $kind custom or rate.
	 * @return int Unix time, 0 when it may be asked now.
	 */
	public static function waits( $zid, $kind ) {
		$s = self::store();
		$f = $s['refused'][ $zid ][ $kind ] ?? null;
		if ( ! is_array( $f ) ) {
			return 0;
		}
		$next = (int) ( $f['at'] ?? 0 ) + ( (int) ( $f['n'] ?? 0 ) >= 3 ? DAY_IN_SECONDS : HOUR_IN_SECONDS );
		return $next > time() ? $next : 0;
	}

	/**
	 * The refusals of the zones DoctorX follows to (nothing is asked of Cloudflare).
	 *
	 * @return array[] zone, kind (custom or rate), code (HTTP status), next (Unix time it is asked again by itself).
	 */
	public static function refusals() {
		$s   = self::store();
		$out = array();
		if ( empty( $s['office_follow'] ) && empty( $s['office_zones'] ) ) {
			return $out; // Shown only with the follow box or a zone ticked.
		}
		foreach ( self::follow_zones() as $zid ) {
			foreach ( (array) ( $s['refused'][ $zid ] ?? array() ) as $kind => $f ) {
				$out[] = array(
					'zone' => (string) $zid,
					'kind' => (string) $kind,
					'code' => (int) ( $f['code'] ?? 0 ),
					'next' => (int) ( $f['at'] ?? 0 ) + ( (int) ( $f['n'] ?? 0 ) >= 3 ? DAY_IN_SECONDS : HOUR_IN_SECONDS ),
				);
			}
		}
		return $out;
	}

	/**
	 * A read DoctorX makes by itself (a lookup of the trusted names, the Sign-in tab): after a refusal the zone's rules
	 * of that kind are not asked again before waits() allows it.
	 *
	 * @param string $zid  Zone.
	 * @param string $kind custom or rate.
	 * @return array As phase().
	 */
	private static function auto_phase( $zid, $kind ) {
		$next = self::waits( $zid, $kind );
		if ( $next ) {
			return array( 'ok' => false, 'set' => null, 'errors' => self::refused_words( $kind, $next ), 'refused' => true );
		}
		$p = self::phase( $zid, self::KINDS[ $kind ] );
		if ( $p['refused'] ) {
			$p['errors'] = self::refused_words( $kind, self::waits( $zid, $kind ) );
		}
		return $p;
	}

	/**
	 * A refusal in plain words, for the record and the screen.
	 *
	 * @param string $kind custom or rate.
	 * @param int    $next When it is asked again by itself.
	 * @return string
	 */
	private static function refused_words( $kind, $next ) {
		return 'rate' === $kind
			/* translators: %s: a time */
			? sprintf( __( 'the token may not read the rate limiting rules here, they are asked again at %s', 'doctorx-hardening' ), DoctorX_Hardening_Two_Step::when_words( (int) $next ) )
			/* translators: %s: a time */
			: sprintf( __( 'the token may not read the custom rules here, they are asked again at %s', 'doctorx-hardening' ), DoctorX_Hardening_Two_Step::when_words( (int) $next ) );
	}

	/** The fields of a rule that make it what it is (what a preview and an undo compare and send). */
	public static function core( array $rule ) {
		$keep = array_intersect_key( $rule, array_flip( array( 'description', 'expression', 'action', 'enabled', 'action_parameters', 'ratelimit' ) ) );
		ksort( $keep );
		return $keep;
	}

	/**
	 * Every field of a rule that Undo must send back for the rule to be as it was (core() plus the settings a rule
	 * of another tool may carry: its logging choice, a leaked-password check).
	 *
	 * @param array $rule A rule as Cloudflare lists it.
	 * @return array
	 */
	public static function restorable( array $rule ) {
		$keep = array_intersect_key( $rule, array_flip( array( 'description', 'expression', 'action', 'enabled', 'action_parameters', 'ratelimit', 'logging', 'exposed_credential_check' ) ) );
		ksort( $keep );
		return $keep;
	}

	/**
	 * The addresses a DoctorX rule leaves out (the trusted addresses as it was last written with them).
	 *
	 * @param array $rule A rule as Cloudflare lists it.
	 * @return string[]|null The addresses (none when the rule holds none), null when the rule is not as DoctorX writes
	 *                       it (its lists of addresses differ: changed in the dashboard).
	 */
	public static function held( array $rule ) {
		$expr = (string) ( $rule['expression'] ?? '' );
		if ( self::T_OFFICE === (string) ( $rule['description'] ?? '' ) ) {
			return preg_match( '/^\(ip\.src in \{([^{}]*)\}\)$/', $expr, $m ) ? preg_split( '/\s+/', trim( $m[1] ), -1, PREG_SPLIT_NO_EMPTY ) : null;
		}
		preg_match_all( '/ and not ip\.src in \{([^{}]*)\}/', $expr, $m );
		$lists = array_values( array_unique( array_map( 'trim', $m[1] ) ) );
		if ( count( $lists ) > 1 ) {
			return null;
		}
		return $lists ? preg_split( '/\s+/', $lists[0], -1, PREG_SPLIT_NO_EMPTY ) : array();
	}

	/**
	 * Is a DoctorX rule exactly what DoctorX itself writes with the settings of this site (the same builder as Apply:
	 * wanted() and office_rule()), apart from its trusted addresses? The host names are read from the rule itself, and
	 * both choices for XML-RPC are tried, because those are chosen per zone when it is applied.
	 *
	 * @param array $rule A rule as Cloudflare lists it.
	 * @return bool
	 */
	public static function as_built( array $rule ) {
		$t    = (string) ( $rule['description'] ?? '' );
		$held = self::held( $rule );
		if ( null === $held ) {
			return false;
		}
		if ( self::T_OFFICE === $t ) {
			return $held && self::core( $rule ) === self::core( self::office_rule( $held ) );
		}
		if ( ! isset( self::EXCEPT[ $t ] ) ) {
			return false;
		}
		$expr  = (string) ( $rule['expression'] ?? '' );
		$hosts = array();
		if ( preg_match( '/^\(http\.host in \{((?:"(?:[^"\\\\]|\\\\.)*" ?)+)\}\)/', $expr, $m ) ) {
			preg_match_all( '/"((?:[^"\\\\]|\\\\.)*)"/', $m[1], $hm );
			foreach ( $hm[1] as $h ) {
				$hosts[] = (string) preg_replace( '/\\\\(.)/', '$1', $h );
			}
		} elseif ( 0 !== strpos( $expr, '(true)' ) ) {
			return false;
		}
		foreach ( array( false, true ) as $xmlrpc ) {
			$want = self::wanted(
				array(
					'hosts'  => $hosts,
					'xmlrpc' => $xmlrpc,
					'probe2' => true,
					'rate'   => true,
					'office' => $held,
				)
			);
			foreach ( array_merge( $want['custom'], array( $want['rate'] ) ) as $w ) {
				if ( $t === (string) $w['description'] && self::core( $w ) === self::core( $rule ) ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * The DoctorX rules that were not as DoctorX writes them at their zone's first read (see as_built()): they are left
	 * alone and named on the screen. Nothing is asked of Cloudflare.
	 *
	 * @return array[] zone, title.
	 */
	public static function differs() {
		$s   = self::store();
		$out = array();
		if ( empty( $s['office_follow'] ) && empty( $s['office_zones'] ) ) {
			return $out; // Shown only with the follow box or a zone ticked.
		}
		foreach ( isset( $s['rules'] ) && is_array( $s['rules'] ) ? $s['rules'] : array() as $zid => $rules ) {
			foreach ( (array) $rules as $title => $rec ) {
				if ( ! empty( $rec['differs'] ) && empty( $rec['print'] ) ) {
					$out[] = array(
						'zone'  => (string) $zid,
						'title' => (string) $title,
					);
				}
			}
		}
		return $out;
	}

	/** The fingerprint of a rule as DoctorX wrote it (to see a change made in the dashboard since). */
	private static function print_of( array $rule ) {
		return md5( (string) wp_json_encode( self::core( $rule ) ) );
	}

	/**
	 * Note the DoctorX rules of a zone as they were read or written: which addresses each leaves out (for the list of
	 * rules that still hold an old address) and, when DoctorX wrote it, its fingerprint.
	 *
	 * @param string   $zid    Zone.
	 * @param array    $rules  Rules as Cloudflare lists them (other rules are skipped).
	 * @param string[] $wrote  Titles DoctorX has just written.
	 * @param string[] $gone   Titles DoctorX has just taken away.
	 * @param string[] $first  The kinds (custom, rate) read for the first time on this zone (see first_read()): a rule of
	 *                         those without a fingerprint yet gets the one it has now when it is exactly what DoctorX
	 *                         writes (see as_built()). Otherwise it is noted as different, left alone and named on the
	 *                         screen.
	 */
	private static function note_rules( $zid, array $rules, array $wrote = array(), array $gone = array(), array $first = array() ) {
		$s    = self::store();
		$was  = $s;
		$keep = isset( $s['rules'][ $zid ] ) && is_array( $s['rules'][ $zid ] ) ? $s['rules'][ $zid ] : array();
		foreach ( $rules as $rule ) {
			$t = is_array( $rule ) ? (string) ( $rule['description'] ?? '' ) : '';
			if ( ! isset( self::EXCEPT[ $t ] ) && self::T_OFFICE !== $t ) {
				continue;
			}
			$set           = self::held( $rule );
			$keep[ $t ]    = isset( $keep[ $t ] ) && is_array( $keep[ $t ] ) ? $keep[ $t ] : array();
			$keep[ $t ]['set'] = null === $set ? array() : array_values( $set );
			if ( in_array( $t, $wrote, true ) ) {
				$keep[ $t ]['print'] = self::print_of( $rule );
				unset( $keep[ $t ]['differs'] );
			} elseif ( in_array( self::EXCEPT[ $t ] ?? 'custom', $first, true ) && empty( $keep[ $t ]['print'] ) ) {
				if ( self::as_built( $rule ) ) {
					$keep[ $t ]['print'] = self::print_of( $rule );
					unset( $keep[ $t ]['differs'] );
				} else {
					$keep[ $t ]['differs'] = 1; // Changed in the dashboard before this read: not taken as DoctorX's.
				}
			}
		}
		foreach ( $gone as $t ) {
			unset( $keep[ $t ] );
		}
		if ( $keep ) {
			$s['rules'][ $zid ] = $keep;
		} else {
			unset( $s['rules'][ $zid ] );
		}
		if ( empty( $s['rules'] ) ) {
			unset( $s['rules'] );
		}
		if ( $s !== $was ) {
			self::save_store( $s );
		}
	}

	/**
	 * The rule with a title in what Cloudflare answered after a change (the ruleset as it is now), or what was sent.
	 *
	 * @param array  $r     An api() answer.
	 * @param string $title Title.
	 * @param array  $sent  The rule as it was sent.
	 * @return array
	 */
	private static function answered( array $r, $title, array $sent ) {
		foreach ( (array) ( is_array( $r['result'] ) ? ( $r['result']['rules'] ?? array() ) : array() ) as $rule ) {
			if ( is_array( $rule ) && (string) ( $rule['description'] ?? '' ) === (string) $title ) {
				return $rule;
			}
		}
		return $sent;
	}

	/**
	 * The difference for a zone, without changing anything.
	 *
	 * @param string $zone_id Zone.
	 * @param array  $opt     See wanted().
	 * @return array|WP_Error lines (array of state, title), plan (what Apply sends), digest (of what was read).
	 */
	public static function preview( $zone_id, array $opt ) {
		$want   = self::wanted( $opt );
		$custom = self::phase( $zone_id, 'http_request_firewall_custom' );
		if ( ! $custom['ok'] ) {
			return new WP_Error( 'drx_cf', $custom['errors'] );
		}
		$rate = array( 'ok' => true, 'set' => null );
		if ( $want['rate'] ) {
			$rate = self::phase( $zone_id, 'http_ratelimit' );
			if ( ! $rate['ok'] ) {
				return new WP_Error( 'drx_cf', $rate['errors'] );
			}
		}
		$have  = $custom['set'] ? (array) ( $custom['set']['rules'] ?? array() ) : array();
		$lines = array();
		$plan  = array( 'custom' => array(), 'rate' => null );
		foreach ( $want['custom'] as $w ) {
			$hit = null;
			foreach ( $have as $h ) {
				if ( isset( $h['description'] ) && (string) $h['description'] === $w['description'] ) {
					$hit = $h;
					break;
				}
			}
			if ( ! $hit ) {
				$lines[]            = array( 'add', $w['description'] );
				$plan['custom'][]   = array( 'do' => 'add', 'rule' => $w );
			} elseif ( self::core( $hit ) !== self::core( $w ) ) {
				$lines[]          = array( 'replace', $w['description'] );
				$plan['custom'][] = array( 'do' => 'replace', 'id' => (string) $hit['id'], 'rule' => $w, 'before' => self::restorable( $hit ) );
			} else {
				$lines[] = array( 'same', $w['description'] );
			}
		}
		$others = 0;
		foreach ( $have as $h ) {
			if ( 0 !== strpos( (string) ( $h['description'] ?? '' ), self::MARK ) ) {
				++$others;
			}
		}
		if ( $want['rate'] ) {
			$rules = $rate['set'] ? (array) ( $rate['set']['rules'] ?? array() ) : array();
			$mine  = array_filter(
				$rules,
				static function ( $r ) {
					return self::T_RATE === (string) ( $r['description'] ?? '' );
				}
			);
			$not   = count( $rules ) - count( $mine );
			if ( $not > 0 ) {
				$lines[] = array( 'skip', self::T_RATE );
			} elseif ( $mine && self::core( reset( $mine ) ) === self::core( $want['rate'] ) ) {
				$lines[] = array( 'same', self::T_RATE );
			} else {
				$lines[]             = array( $mine ? 'replace' : 'add', self::T_RATE );
				$plan['rate']        = $want['rate'];
				$plan['rate_before'] = $mine ? self::restorable( reset( $mine ) ) : null;
			}
		}
		$digest = md5( wp_json_encode( array( $zone_id, $custom['set'], $rate['set'], $plan ) ) );
		$seen   = array_merge( $have, $rate['set'] ? (array) ( $rate['set']['rules'] ?? array() ) : array() );
		$same = array();
		foreach ( $lines as $l ) {
			if ( 'same' === $l[0] ) {
				$same[] = $l[1]; // Exactly what DoctorX writes now: its fingerprint is kept.
			}
		}
		$new = array_diff( $want['rate'] ? array( 'custom', 'rate' ) : array( 'custom' ), array_keys( self::read_kinds( $zone_id ) ) );
		if ( $new ) {
			self::was_read( $zone_id, $seen, $same, $new ); // The first read of these kinds of rule (see first_read()).
		} else {
			self::note_rules( $zone_id, $seen, $same );
		}
		return array( 'lines' => $lines, 'plan' => $plan, 'digest' => $digest, 'others' => $others, 'count' => count( $have ) );
	}

	/**
	 * Apply what a preview showed. The zone is read again: when it is not as it was at the preview, nothing is
	 * sent. Before the first change, the zone's rules as they are now are kept for Undo.
	 *
	 * @param string $zone_id Zone.
	 * @param array  $opt     See wanted().
	 * @param string $digest  The preview's digest.
	 * @return array|WP_Error done (array of lines), failed (array of lines).
	 */
	public static function apply( $zone_id, array $opt, $digest ) {
		$now = self::preview( $zone_id, $opt );
		if ( is_wp_error( $now ) ) {
			return $now;
		}
		if ( ! hash_equals( (string) $now['digest'], (string) $digest ) ) {
			return new WP_Error( 'drx_cf_changed', __( 'The zone\'s rules changed after the preview (or the choices did). Nothing was sent. Look at the new preview below.', 'doctorx-hardening' ) );
		}
		if ( ! $now['plan']['custom'] && ! $now['plan']['rate'] ) {
			return array( 'done' => array(), 'failed' => array() );
		}
		$items = array();
		foreach ( $now['plan']['custom'] as $p ) {
			$items[] = array( 'phase' => 'custom', 'title' => (string) $p['rule']['description'], 'before' => 'replace' === $p['do'] ? $p['before'] : null );
		}
		if ( $now['plan']['rate'] ) {
			$items[] = array( 'phase' => 'rate', 'title' => self::T_RATE, 'before' => $now['plan']['rate_before'] ?? null );
		}
		self::keep_undo( $zone_id, __( 'before the DoctorX rules were applied', 'doctorx-hardening' ), $items );
		$done   = array();
		$failed = array();
		$z      = '/zones/' . rawurlencode( $zone_id ) . '/rulesets';
		if ( $now['plan']['custom'] ) {
			$cur = self::phase( $zone_id, 'http_request_firewall_custom' );
			if ( null === $cur['set'] ) {
				$rules = array();
				foreach ( $now['plan']['custom'] as $p ) {
					$rules[] = $p['rule'];
				}
				$r = self::api( 'PUT', $z . '/phases/http_request_firewall_custom/entrypoint', array( 'rules' => $rules ) );
				foreach ( $now['plan']['custom'] as $p ) {
					if ( $r['success'] ) {
						$done[] = $p['rule']['description'];
						self::note_rules( $zone_id, array( self::answered( $r, $p['rule']['description'], $p['rule'] ) ), array( $p['rule']['description'] ) );
					} else {
						$failed[] = $p['rule']['description'] . ': ' . $r['errors'];
					}
				}
			} else {
				$set_id = rawurlencode( (string) $cur['set']['id'] );
				foreach ( $now['plan']['custom'] as $p ) {
					$r = 'add' === $p['do']
						? self::api( 'POST', $z . '/' . $set_id . '/rules', $p['rule'] )
						: self::api( 'PATCH', $z . '/' . $set_id . '/rules/' . rawurlencode( $p['id'] ), $p['rule'] );
					if ( $r['success'] ) {
						$done[] = $p['rule']['description'];
						self::note_rules( $zone_id, array( self::answered( $r, $p['rule']['description'], $p['rule'] ) ), array( $p['rule']['description'] ) );
					} else {
						$failed[] = $p['rule']['description'] . ': ' . $r['errors'];
					}
				}
			}
		}
		if ( $now['plan']['rate'] ) {
			$r = self::api( 'PUT', $z . '/phases/http_ratelimit/entrypoint', array( 'rules' => array( $now['plan']['rate'] ) ) );
			if ( $r['success'] ) {
				$done[] = self::T_RATE;
				self::note_rules( $zone_id, array( self::answered( $r, self::T_RATE, $now['plan']['rate'] ) ), array( self::T_RATE ) );
			} else {
				$failed[] = self::T_RATE . ': ' . $r['errors'];
			}
		}
		return array( 'done' => $done, 'failed' => $failed );
	}

	/**
	 * Keep what an Apply or Copy is about to do, for Undo (three per zone). With $items (review 2): only the
	 * DoctorX rules it touches, each with its state before (null: it was added), so Undo takes back exactly that and
	 * leaves every rule added or changed in Cloudflare's dashboard afterwards. Without: the whole zone (older points).
	 *
	 * @param string     $zone_id Zone.
	 * @param string     $what    What was about to happen.
	 * @param array|null $items   phase (custom|rate), title, before (rule or null).
	 * @return bool
	 */
	public static function keep_undo( $zone_id, $what, $items = null ) {
		$snap = array( 'at' => time(), 'what' => (string) $what );
		if ( is_array( $items ) ) {
			$snap['v']     = 2;
			$snap['items'] = array_values( $items );
			$s = self::store();
			$s['undo'][ $zone_id ]   = isset( $s['undo'][ $zone_id ] ) && is_array( $s['undo'][ $zone_id ] ) ? $s['undo'][ $zone_id ] : array();
			$s['undo'][ $zone_id ][] = $snap;
			$s['undo'][ $zone_id ]   = array_slice( $s['undo'][ $zone_id ], -3 );
			self::save_store( $s );
			return true;
		}
		foreach ( array( 'custom' => 'http_request_firewall_custom', 'rate' => 'http_ratelimit' ) as $k => $phase ) {
			$p = self::phase( $zone_id, $phase );
			if ( ! $p['ok'] ) {
				$snap[ $k ] = false; // Could not be read (a token without rate-limit rights): not touched by Undo either.
				continue;
			}
			$snap[ $k ] = null === $p['set'] ? null : array_map( array( __CLASS__, 'restorable' ), (array) ( $p['set']['rules'] ?? array() ) );
		}
		$s = self::store();
		$s['undo'][ $zone_id ]   = isset( $s['undo'][ $zone_id ] ) && is_array( $s['undo'][ $zone_id ] ) ? $s['undo'][ $zone_id ] : array();
		$s['undo'][ $zone_id ][] = $snap;
		$s['undo'][ $zone_id ]   = array_slice( $s['undo'][ $zone_id ], -3 );
		self::save_store( $s );
		return true;
	}

	/** @return array|null The newest undo of a zone. */
	public static function last_undo( $zone_id ) {
		$s = self::store();
		return ! empty( $s['undo'][ $zone_id ] ) ? end( $s['undo'][ $zone_id ] ) : null;
	}

	/**
	 * Put a zone's rules back as they were before the last Apply (or copy).
	 *
	 * @param string $zone_id Zone.
	 * @return array|WP_Error done, failed.
	 */
	public static function undo( $zone_id ) {
		$s = self::store();
		if ( empty( $s['undo'][ $zone_id ] ) ) {
			return new WP_Error( 'drx_cf_none', __( 'There is nothing to undo for this zone.', 'doctorx-hardening' ) );
		}
		$snap   = array_pop( $s['undo'][ $zone_id ] );
		if ( 2 === (int) ( $snap['v'] ?? 0 ) ) {
			$r = self::undo_items( $zone_id, (array) $snap['items'] );
			if ( ! $r['failed'] ) {
				self::save_store( $s );
			}
			return $r;
		}
		$done   = array();
		$failed = array();
		$z      = '/zones/' . rawurlencode( $zone_id ) . '/rulesets/phases/';
		foreach ( array( 'custom' => 'http_request_firewall_custom', 'rate' => 'http_ratelimit' ) as $k => $phase ) {
			if ( false === $snap[ $k ] ) {
				continue;
			}
			$r = self::api( 'PUT', $z . $phase . '/entrypoint', array( 'rules' => null === $snap[ $k ] ? array() : array_values( $snap[ $k ] ) ) );
			if ( $r['success'] ) {
				$done[] = $phase;
			} else {
				$failed[] = $phase . ': ' . $r['errors'];
			}
		}
		if ( ! $failed ) {
			unset( $s['rules'][ $zone_id ], $s['read'][ $zone_id ] ); // The whole zone was put back: what DoctorX wrote there is not known now.
			self::save_store( $s ); // Kept until it worked: a failed undo can be pressed again.
		}
		return array( 'done' => $done, 'failed' => $failed );
	}

	/**
	 * Take back what one Apply or Copy did, rule by rule (Cloudflare's Rulesets API: DELETE, PATCH or POST one rule
	 * of the zone's entrypoint ruleset). A rule it added is deleted (found by its DoctorX title; already gone is
	 * fine); a rule it changed gets its earlier content back (put back when it was deleted since). Nothing else of
	 * the zone is read back or sent: rules added or changed in the dashboard since stay as they are.
	 *
	 * @param string $zone_id Zone.
	 * @param array  $items   From keep_undo().
	 * @return array done, failed.
	 */
	private static function undo_items( $zone_id, array $items ) {
		$done   = array();
		$failed = array();
		$sets   = array();
		$z      = '/zones/' . rawurlencode( $zone_id ) . '/rulesets/';
		foreach ( array_reverse( $items ) as $it ) {
			$phase = 'rate' === ( $it['phase'] ?? '' ) ? 'http_ratelimit' : 'http_request_firewall_custom';
			if ( ! isset( $sets[ $phase ] ) ) {
				$p = self::phase( $zone_id, $phase );
				if ( ! $p['ok'] ) {
					$failed[] = (string) $it['title'] . ': ' . $p['errors'];
					continue;
				}
				$sets[ $phase ] = $p['set'];
			}
			$set   = $sets[ $phase ];
			$title = (string) ( $it['title'] ?? '' );
			$now   = null;
			foreach ( (array) ( $set['rules'] ?? array() ) as $rule ) {
				if ( isset( $rule['description'] ) && $title === (string) $rule['description'] ) {
					$now = $rule;
					break;
				}
			}
			$before = isset( $it['before'] ) && is_array( $it['before'] ) ? $it['before'] : null;
			if ( null === $before && null === $now ) {
				$done[] = $title; // Added then, gone already.
				continue;
			}
			if ( empty( $set['id'] ) ) {
				$r = self::api( 'PUT', $z . 'phases/' . $phase . '/entrypoint', array( 'rules' => array( $before ) ) );
			} elseif ( null === $before ) {
				$r = self::api( 'DELETE', $z . rawurlencode( (string) $set['id'] ) . '/rules/' . rawurlencode( (string) $now['id'] ) );
			} elseif ( null === $now ) {
				// The trusted-address rule goes back first in the zone: after the other rules it would not let the trusted addresses past them.
				$r = self::api( 'POST', $z . rawurlencode( (string) $set['id'] ) . '/rules', self::T_OFFICE === $title ? $before + array( 'position' => array( 'index' => 1 ) ) : $before );
			} else {
				$r = self::api( 'PATCH', $z . rawurlencode( (string) $set['id'] ) . '/rules/' . rawurlencode( (string) $now['id'] ), $before );
			}
			if ( $r['success'] ) {
				$done[] = $title;
				if ( null === $before ) {
					self::note_rules( $zone_id, array(), array(), array( $title ) );
				} else {
					self::note_rules( $zone_id, array( self::answered( $r, $title, $before ) ), array( $title ) );
				}
				if ( is_array( $r['result'] ) && isset( $r['result']['rules'] ) ) {
					$sets[ $phase ] = $r['result']; // Cloudflare answers with the ruleset as it is now.
				} else {
					unset( $sets[ $phase ] );
				}
			} else {
				$failed[] = $title . ': ' . $r['errors'];
			}
		}
		return array( 'done' => $done, 'failed' => $failed );
	}

	/**
	 * Copy the DoctorX rules of one zone to another: the target gets those it does not have (by title); nothing
	 * of the target is changed or removed. With $apply false, only what would be added.
	 *
	 * @return array|WP_Error add (titles), done, failed.
	 */
	public static function copy( $from_zone, $to_zone, $apply = false ) {
		$zones = self::zones();
		$name  = is_array( $zones ) ? (string) array_search( $to_zone, $zones, true ) : '';
		$src   = self::phase( $from_zone, 'http_request_firewall_custom' );
		$dst = self::phase( $to_zone, 'http_request_firewall_custom' );
		if ( ! $src['ok'] || ! $dst['ok'] ) {
			return new WP_Error( 'drx_cf', $src['ok'] ? $dst['errors'] : $src['errors'] );
		}
		$have = array();
		foreach ( (array) ( $dst['set']['rules'] ?? array() ) as $r ) {
			$have[ (string) ( $r['description'] ?? '' ) ] = true;
		}
		$todo = array();
		foreach ( (array) ( $src['set']['rules'] ?? array() ) as $r ) {
			$d = (string) ( $r['description'] ?? '' );
			// The trusted-address rule goes only to the zones ticked for it (where a trusted name's new address follows).
			if ( 0 === strpos( $d, self::MARK ) && self::T_OFFICE !== $d && ! isset( $have[ $d ] ) ) {
				$one = array_intersect_key( self::core( $r ), array_flip( array( 'description', 'expression', 'action', 'enabled', 'action_parameters' ) ) );
				// The rules are limited to the first zone's host names: on the second zone they would never match.
				// They take the second zone's name and its www. instead (review 1).
				if ( '' !== $name && isset( $one['expression'] ) ) {
					$one['expression'] = (string) preg_replace( '/^\(http\.host in \{[^}]*\}\)/', '(http.host in {' . self::lit( $name ) . ' ' . self::lit( 'www.' . $name ) . '})', (string) $one['expression'] );
				}
				$todo[] = $one;
			}
		}
		$out = array( 'add' => wp_list_pluck( $todo, 'description' ), 'done' => array(), 'failed' => array() );
		if ( ! $apply || ! $todo ) {
			return $out;
		}
		$items = array();
		foreach ( $todo as $rule ) {
			$items[] = array( 'phase' => 'custom', 'title' => (string) $rule['description'], 'before' => null );
		}
		self::keep_undo( $to_zone, __( 'before DoctorX rules were copied here', 'doctorx-hardening' ), $items );
		$z = '/zones/' . rawurlencode( $to_zone ) . '/rulesets';
		if ( null === $dst['set'] || empty( $dst['set']['id'] ) ) {
			$r = self::api( 'PUT', $z . '/phases/http_request_firewall_custom/entrypoint', array( 'rules' => array_values( $todo ) ) );
			if ( $r['success'] ) {
				$out['done'] = $out['add'];
				foreach ( $todo as $rule ) {
					self::note_rules( $to_zone, array( self::answered( $r, $rule['description'], $rule ) ), array( $rule['description'] ) );
				}
			} else {
				$out['failed'][] = $r['errors'];
			}
			return $out;
		}
		// Added one by one: the zone's own rules are never sent back (and so never changed).
		foreach ( $todo as $rule ) {
			$r = self::api( 'POST', $z . '/' . rawurlencode( (string) $dst['set']['id'] ) . '/rules', $rule );
			if ( $r['success'] ) {
				$out['done'][] = $rule['description'];
				self::note_rules( $to_zone, array( self::answered( $r, $rule['description'], $rule ) ), array( $rule['description'] ) );
			} else {
				$out['failed'][] = $rule['description'] . ': ' . $r['errors'];
			}
		}
		return $out;
	}

	/* ------------------------------------------------------------------ trusted addresses on every zone */

	/**
	 * The ticked zones that the token still sees (zone ids).
	 *
	 * @return string[]
	 */
	public static function office_zones() {
		$s     = self::store();
		$ticks = isset( $s['office_zones'] ) && is_array( $s['office_zones'] ) ? array_map( 'strval', $s['office_zones'] ) : array();
		if ( ! $ticks ) {
			return array();
		}
		$zones = self::zones();
		return is_wp_error( $zones ) ? array() : array_values( array_intersect( $zones, $ticks ) );
	}

	/** @return bool Is "follow a trusted name's new address at Cloudflare" ticked? */
	public static function follows() {
		$s = self::store();
		return ! empty( $s['office_follow'] );
	}

	/**
	 * Keep the ticked zones and the follow box.
	 *
	 * @param string[] $zone_ids Ticked zones (only zones the token sees are kept).
	 * @param bool     $follow   Follow a trusted name's new address.
	 */
	public static function set_office( array $zone_ids, $follow ) {
		$zones = self::zones();
		$zones = is_wp_error( $zones ) ? array() : $zones;
		$s     = self::store();
		$s['office_zones']  = array_values( array_intersect( $zones, array_map( 'strval', $zone_ids ) ) );
		$s['office_follow'] = $follow ? 1 : 0;
		if ( ! $s['office_zones'] ) {
			unset( $s['office_zones'] );
		}
		if ( ! $s['office_follow'] ) {
			unset( $s['office_follow'] );
		}
		unset( $s['refused'] ); // Saved ticks: each zone is asked at once.
		self::save_store( $s );
	}

	/**
	 * The rule that lets the trusted addresses through on a zone: it skips the zone's remaining custom rules, its rate
	 * limits and its managed rules for them. It is put first, so the rules after it do not stop those addresses.
	 *
	 * @param string[] $addrs Addresses and ranges (from office_set()).
	 * @return array
	 */
	public static function office_rule( array $addrs ) {
		return array(
			'description'       => self::T_OFFICE,
			'expression'        => '(ip.src in {' . implode( ' ', $addrs ) . '})',
			'action'            => 'skip',
			'action_parameters' => array(
				'ruleset' => 'current',
				'phases'  => array( 'http_ratelimit', 'http_request_firewall_managed' ),
			),
			'enabled'           => true,
		);
	}

	/**
	 * The difference on each ticked zone, without changing anything. Zones that are not ticked are not read.
	 *
	 * @param string[] $zone_ids Ticked zones.
	 * @return array zones (id => lines, plan, error), digest (of everything read).
	 */
	public static function office_preview( array $zone_ids ) {
		$addrs = self::office_set();
		$out   = array( 'zones' => array(), 'addrs' => $addrs, 'digest' => '' );
		$read  = array();
		foreach ( $zone_ids as $zid ) {
			$zid = (string) $zid;
			$p   = self::phase( $zid, 'http_request_firewall_custom' );
			if ( ! $p['ok'] ) {
				$out['zones'][ $zid ] = array( 'lines' => array(), 'plan' => null, 'error' => (string) $p['errors'] );
				$read[ $zid ]         = 'error';
				continue;
			}
			$read[ $zid ] = $p['set'];
			self::note_rules( $zid, (array) ( $p['set']['rules'] ?? array() ) );
			$hit          = null;
			foreach ( (array) ( $p['set']['rules'] ?? array() ) as $h ) {
				if ( isset( $h['description'] ) && self::T_OFFICE === (string) $h['description'] ) {
					$hit = $h;
					break;
				}
			}
			if ( ! $addrs ) {
				// No trusted address left: the rule that lets the old ones through is taken away (shown first, then Apply).
				$plan = $hit && ! empty( $p['set']['id'] ) ? array( 'do' => 'remove', 'id' => (string) $hit['id'], 'before' => self::restorable( $hit ), 'entry' => (string) $p['set']['id'] ) : null;
				$out['zones'][ $zid ] = array( 'lines' => array( array( $plan ? 'remove' : 'none', self::T_OFFICE ) ), 'plan' => $plan, 'error' => '' );
				continue;
			}
			$want = self::office_rule( $addrs );
			if ( ! $hit ) {
				$plan = array( 'do' => 'add', 'rule' => $want, 'entry' => null === $p['set'] || empty( $p['set']['id'] ) ? '' : (string) $p['set']['id'] );
				$line = 'add';
			} elseif ( self::core( $hit ) !== self::core( $want ) ) {
				$plan = array( 'do' => 'replace', 'id' => (string) $hit['id'], 'rule' => $want, 'before' => self::restorable( $hit ), 'entry' => (string) ( $p['set']['id'] ?? '' ) );
				$line = 'replace';
			} else {
				$plan = null;
				$line = 'same';
			}
			$out['zones'][ $zid ] = array( 'lines' => array( array( $line, self::T_OFFICE ) ), 'plan' => $plan, 'error' => '' );
		}
		$out['digest'] = md5( (string) wp_json_encode( array( $read, $out['zones'], $addrs ) ) );
		return $out;
	}

	/**
	 * Apply what an office preview showed, zone by zone. Every ticked zone is read again first: when any of them is not
	 * as it was at the preview, or is no longer ticked, nothing is sent. What each zone's rule was is kept first, for that zone's Undo.
	 *
	 * @param string[] $zone_ids Ticked zones.
	 * @param string   $digest   The preview's digest.
	 * @return array|WP_Error done (zone id => text), failed (zone id => text).
	 */
	public static function office_apply( array $zone_ids, $digest ) {
		// A zone unticked after the preview (by another administrator, for example) is not changed: nothing is sent.
		if ( array_diff( array_map( 'strval', $zone_ids ), self::office_zones() ) ) {
			return new WP_Error( 'drx_cf_changed', __( 'The ticked zones changed after the preview. Nothing was sent. Look at the new preview below.', 'doctorx-hardening' ) );
		}
		$now = self::office_preview( $zone_ids );
		if ( ! hash_equals( (string) $now['digest'], (string) $digest ) ) {
			return new WP_Error( 'drx_cf_changed', __( 'A zone\'s rules or the trusted addresses changed after the preview. Nothing was sent. Look at the new preview below.', 'doctorx-hardening' ) );
		}
		$done   = array();
		$failed = array();
		foreach ( $now['zones'] as $zid => $z ) {
			$plan = $z['plan'];
			if ( ! $plan ) {
				continue;
			}
			$zid = (string) $zid;
			self::keep_undo( $zid, __( 'before the trusted addresses rule was applied', 'doctorx-hardening' ), array( array( 'phase' => 'custom', 'title' => self::T_OFFICE, 'before' => 'add' === $plan['do'] ? null : $plan['before'] ) ) );
			$base = '/zones/' . rawurlencode( $zid ) . '/rulesets';
			if ( 'remove' === $plan['do'] ) {
				$r = self::api( 'DELETE', $base . '/' . rawurlencode( $plan['entry'] ) . '/rules/' . rawurlencode( $plan['id'] ) );
			} elseif ( 'add' === $plan['do'] && '' === $plan['entry'] ) {
				$r = self::api( 'PUT', $base . '/phases/http_request_firewall_custom/entrypoint', array( 'rules' => array( $plan['rule'] ) ) );
			} elseif ( 'add' === $plan['do'] ) {
				$r = self::api( 'POST', $base . '/' . rawurlencode( $plan['entry'] ) . '/rules', $plan['rule'] + array( 'position' => array( 'index' => 1 ) ) );
			} else {
				$r = self::api( 'PATCH', $base . '/' . rawurlencode( $plan['entry'] ) . '/rules/' . rawurlencode( $plan['id'] ), $plan['rule'] );
			}
			if ( $r['success'] ) {
				if ( 'remove' === $plan['do'] ) {
					self::note_rules( $zid, array(), array(), array( self::T_OFFICE ) );
				} else {
					self::note_rules( $zid, array( self::answered( $r, self::T_OFFICE, $plan['rule'] ) ), array( self::T_OFFICE ) );
				}
				$s = self::store();
				if ( isset( $s['office_cut'][ $zid ] ) ) {
					unset( $s['office_cut'][ $zid ] );
					self::save_store( $s );
				}
				$done[ $zid ] = array(
					'add'     => __( 'added', 'doctorx-hardening' ),
					'replace' => __( 'replaced', 'doctorx-hardening' ),
					'remove'  => __( 'taken away', 'doctorx-hardening' ),
				)[ $plan['do'] ];
			} else {
				$failed[ $zid ] = (string) $r['errors'];
			}
		}
		return array( 'done' => $done, 'failed' => $failed );
	}

	/**
	 * Read each zone of follow_zones() once (its custom and rate limit rules) and keep the addresses and fingerprints of
	 * its DoctorX rules. A rule written before had no fingerprint, so a change made in the dashboard since could not be
	 * seen, and a zone not read since was missing from the list of rules that still hold an old address. Only with the
	 * follow box or a zone ticked, with a token, on a website that may send, and only the zones not read yet. It runs
	 * when an administrator opens the Sign-in tab, when the ticks are saved and, with the follow box ticked, before the
	 * trusted names are looked up. Not on a visitor's page load. The owner's Preview of a zone's rules (custom and rate
	 * limit) and of old addresses counts as its first read.
	 *
	 * @return string[] The zones that could not be read (they are read at the next lookup).
	 */
	public static function first_read() {
		$s = self::store();
		if ( ( empty( $s['office_follow'] ) && empty( $s['office_zones'] ) ) || ! self::connected() ) {
			return array();
		}
		if ( class_exists( 'DoctorX_Hardening_Activity_Forward' ) && ! DoctorX_Hardening_Activity_Forward::may_send() ) {
			return array();
		}
		$failed = array();
		foreach ( self::follow_zones() as $zid ) {
			$kinds = self::read_kinds( $zid );
			if ( isset( $kinds['custom'], $kinds['rate'] ) ) {
				continue;
			}
			$p = isset( $kinds['custom'] ) ? array( 'ok' => true, 'set' => null ) : self::auto_phase( $zid, 'custom' );
			$r = $p['ok'] ? self::rate_read( $zid, true ) : array( 'ok' => false );
			if ( ! $p['ok'] || ! $r['ok'] ) {
				$failed[] = $zid; // Not read at all: both kinds wait for the next time.
				continue;
			}
			$new = isset( $kinds['custom'] ) ? array() : array( 'custom' );
			if ( $r['refused'] ) {
				$failed[] = $zid; // Its rate limiting rules are read later, after the refusal's wait.
			} else {
				$new[] = 'rate';
			}
			if ( $new ) {
				self::was_read( $zid, array_merge( (array) ( $p['set']['rules'] ?? array() ), (array) ( $r['set']['rules'] ?? array() ) ), array(), $new );
			}
		}
		return $failed;
	}

	/**
	 * The zones of follow_zones() not read once yet (see first_read()). Nothing is asked of Cloudflare.
	 *
	 * @return string[]
	 */
	public static function unread_zones() {
		$s = self::store();
		if ( empty( $s['office_follow'] ) && empty( $s['office_zones'] ) ) {
			return array();
		}
		$out = array();
		foreach ( self::follow_zones() as $zid ) {
			$kinds = self::read_kinds( $zid );
			if ( empty( $s['refused'][ $zid ] ) && ! isset( $kinds['custom'], $kinds['rate'] ) ) {
				$out[] = $zid; // A refused zone is named apart, with the permission it needs (see refusals()).
			}
		}
		return $out;
	}

	/**
	 * The kinds of rule of a zone read once since DoctorX last put it back whole (see first_read()).
	 *
	 * @param string $zid Zone.
	 * @return array kind => 1.
	 */
	private static function read_kinds( $zid ) {
		$s = self::store();
		return isset( $s['read'][ $zid ] ) && is_array( $s['read'][ $zid ] ) ? $s['read'][ $zid ] : array();
	}

	/**
	 * Note a zone's first read (see first_read()).
	 *
	 * @param string   $zid   Zone.
	 * @param array    $rules Its custom and rate limit rules as read.
	 * @param string[] $same  Titles of rules exactly as DoctorX writes them now (see preview()).
	 * @param string[] $kinds The kinds of rule read (custom, rate).
	 */
	private static function was_read( $zid, array $rules, array $same = array(), array $kinds = array( 'custom', 'rate' ) ) {
		self::note_rules( $zid, $rules, $same, array(), array_values( $kinds ) );
		$s = self::store();
		foreach ( $kinds as $kind ) {
			$s['read'][ $zid ][ $kind ] = 1;
		}
		self::save_store( $s );
	}

	/**
	 * The zones a trusted name's new address follows to: the ticked zones, and this site's own zone when DoctorX's
	 * rules are managed there (DoctorX wrote or read its rules there, or keeps an Undo point for it).
	 *
	 * @return string[]
	 */
	public static function follow_zones() {
		$out  = self::office_zones();
		$site = self::site_zone();
		if ( '' === $site || in_array( $site, $out, true ) ) {
			return $out;
		}
		$s    = self::store();
		$seen = isset( $s['rules'][ $site ] ) && is_array( $s['rules'][ $site ] ) ? $s['rules'][ $site ] : array();
		if ( array_intersect_key( $seen, self::EXCEPT ) || ! empty( $s['undo'][ $site ] ) ) {
			$out[] = $site;
		}
		return $out;
	}

	/**
	 * A trusted host name points to a new address, or lost one, or got it back: with "follow" ticked, change that one
	 * address on each zone of follow_zones(). In the DoctorX trusted-address rule of a ticked zone a move puts the new
	 * address in place of the old one. A lost address ($new '') is taken out, and when it was the rule's only address the
	 * rule is taken away (a rule needs one address at least). An address that comes back ($old '') is put in again, and
	 * the rule is put back first in the zone when this follow took it away. In the other DoctorX rules (block,
	 * challenge, probe paths, rate limit) the same address changes in the list of trusted addresses they leave out (see
	 * except_plan()). The rest of each rule and every other rule of the zone are not sent. A rule changed in the
	 * dashboard since DoctorX wrote it is left alone and noted. Every change of a zone shares one Undo point.
	 * Nothing is asked of Cloudflare when following is not ticked, without a token, or on a website set up not to send.
	 *
	 * @param string        $old  The address the name pointed to ('' when it came back).
	 * @param string        $new  The address it points to now ('' when it was lost).
	 * @param string[]|null $only Only these zones (a second try), null for every zone.
	 * @param string[]      $skip Zones left out (they wait with another address).
	 * @return string What was done, in plain words ('' when following is not ticked). The zones that could not be
	 *                read or changed are in self::$refused, those changed in self::$changed.
	 */
	public static function office_follow( $old, $new, $only = null, array $skip = array() ) {
		self::$refused = array();
		self::$changed = array();
		if ( ! self::follows() || ! self::connected() ) {
			return '';
		}
		if ( class_exists( 'DoctorX_Hardening_Activity_Forward' ) && ! DoctorX_Hardening_Activity_Forward::may_send() ) {
			return __( 'not changed, this website is set up not to send to outside services.', 'doctorx-hardening' );
		}
		$old = (string) $old;
		$new = (string) $new;
		if ( ( '' === $old && '' === $new ) || ( '' !== $old && false === filter_var( $old, FILTER_VALIDATE_IP ) ) || ( '' !== $new && false === filter_var( $new, FILTER_VALIDATE_IP ) ) ) {
			return '';
		}
		$zones  = self::zones();
		$names  = is_wp_error( $zones ) ? array() : array_flip( $zones );
		$said   = array();
		$store  = self::store();
		$cut    = isset( $store['office_cut'] ) && is_array( $store['office_cut'] ) ? $store['office_cut'] : array();
		$ticked = self::office_zones();
		foreach ( self::follow_zones() as $zid ) {
			if ( ( null !== $only && ! in_array( $zid, (array) $only, true ) ) || in_array( $zid, $skip, true ) ) {
				continue;
			}
			$label = isset( $names[ $zid ] ) ? (string) $names[ $zid ] : $zid;
			$p     = self::auto_phase( $zid, 'custom' );
			if ( ! $p['ok'] ) {
				self::$refused[ $zid ] = true;
				/* translators: 1: zone name, 2: Cloudflare's answer */
				$said[] = sprintf( __( '%1$s not read (%2$s)', 'doctorx-hardening' ), $label, $p['errors'] );
				continue;
			}
			if ( in_array( $zid, $ticked, true ) ) {
				$text = self::follow_office( $zid, $label, $p, $old, $new, $cut );
				if ( '' !== $text ) {
					$said[] = $text;
				}
			}
			$rate = self::rate_read( $zid, true );
			if ( ! $rate['ok'] || ( $rate['refused'] && ( isset( self::store()['rules'][ $zid ][ self::T_RATE ] ) || ! isset( self::read_kinds( $zid )['rate'] ) ) ) ) {
				// A DoctorX rate limit rule is there, or whether one is there is not known yet: tried again after the wait.
				self::$refused[ $zid ] = true;
				/* translators: 1: zone name, 2: Cloudflare's answer */
				$said[] = sprintf( __( '%1$s: the rate limit rule was not read (%2$s)', 'doctorx-hardening' ), $label, $rate['errors'] );
			}
			$plan = self::except_plan( $zid, $p['set'], $rate['set'], array( array( $old, $new ) ) );
			$sent = self::except_send( $zid, $plan['items'], true );
			$said = array_merge( $said, self::except_words( $label, $plan['alone'], $sent, $plan['unread'] ) );
			if ( $plan['unread'] ) {
				self::$refused[ $zid ] = true; // Tried again at the next lookup, after the zone's first read.
			}
		}
		$s = self::store();
		if ( $cut ) {
			$s['office_cut'] = $cut;
		} else {
			unset( $s['office_cut'] );
		}
		if ( $s !== self::store() ) {
			self::save_store( $s );
		}
		if ( ! $said && self::follow_zones() ) {
			return __( 'no DoctorX rule held that address.', 'doctorx-hardening' );
		}
		return $said ? implode( ', ', $said ) . '.' : __( 'no zone is ticked.', 'doctorx-hardening' );
	}

	/**
	 * The trusted-address rule of one ticked zone, for office_follow().
	 *
	 * @param string $zid   Zone.
	 * @param string $label Zone name.
	 * @param array  $p     The zone's custom rules as read (phase()).
	 * @param string $old   See office_follow().
	 * @param string $new   See office_follow().
	 * @param array  $cut   The zones whose rule this follow took away (changes).
	 * @return string What was done, in plain words ('' for nothing to say).
	 */
	private static function follow_office( $zid, $label, array $p, $old, $new, array &$cut ) {
		$hit = null;
		foreach ( (array) ( $p['set']['rules'] ?? array() ) as $h ) {
			if ( isset( $h['description'] ) && self::T_OFFICE === (string) $h['description'] ) {
				$hit = $h;
				break;
			}
		}
		$base = '/zones/' . rawurlencode( $zid ) . '/rulesets';
		if ( ! $hit || empty( $p['set']['id'] ) ) {
			if ( '' === $old && ! empty( $cut[ $zid ] ) ) {
				// This follow took the rule away when the name lost its only address: it comes back first in the zone.
				self::follow_undo( $zid, self::T_OFFICE, 'custom', null );
				$rule = self::office_rule( array( $new ) );
				$r    = empty( $p['set']['id'] )
					? self::api( 'PUT', $base . '/phases/http_request_firewall_custom/entrypoint', array( 'rules' => array( $rule ) ) )
					: self::api( 'POST', $base . '/' . rawurlencode( (string) $p['set']['id'] ) . '/rules', $rule + array( 'position' => array( 'index' => 1 ) ) );
				if ( $r['success'] ) {
					unset( $cut[ $zid ] );
					self::$changed[ $zid ] = true;
					self::note_rules( $zid, array( self::answered( $r, self::T_OFFICE, $rule ) ), array( self::T_OFFICE ) );
					/* translators: %s: zone name */
					return sprintf( __( '%s has the rule again', 'doctorx-hardening' ), $label );
				}
				self::$refused[ $zid ] = true;
				/* translators: 1: zone name, 2: Cloudflare's answer */
				return sprintf( __( '%1$s not changed (%2$s)', 'doctorx-hardening' ), $label, $r['errors'] );
			}
			if ( '' === $new ) {
				/* translators: %s: zone name */
				return sprintf( __( '%s has no DoctorX trusted-address rule, so there was nothing to take out', 'doctorx-hardening' ), $label );
			}
			/* translators: %s: zone name */
			return sprintf( __( '%s has no DoctorX trusted-address rule yet (apply it there first)', 'doctorx-hardening' ), $label );
		}
		$items = self::held( $hit );
		if ( null === $items ) {
			/* translators: %s: zone name */
			return sprintf( __( '%s left alone: its rule no longer holds the old address as DoctorX wrote it (changed in the dashboard)', 'doctorx-hardening' ), $label );
		}
		$at = '' === $old ? array() : array_keys( $items, $old, true );
		if ( '' !== $old && ! $at && ( '' === $new || in_array( $new, $items, true ) ) ) {
			// Already as it should be (a second try after another rule of the zone was refused).
			/* translators: %s: zone name */
			return sprintf( __( '%s already holds it', 'doctorx-hardening' ), $label );
		}
		if ( '' !== $old && 1 !== count( $at ) ) {
			/* translators: %s: zone name */
			return sprintf( __( '%s left alone: its rule no longer holds the old address as DoctorX wrote it (changed in the dashboard)', 'doctorx-hardening' ), $label );
		}
		if ( '' === $old && in_array( $new, $items, true ) ) {
			/* translators: %s: zone name */
			return sprintf( __( '%s already holds it', 'doctorx-hardening' ), $label );
		}
		$s = self::store();
		if ( empty( $s['read'][ $zid ]['custom'] ) && empty( $s['rules'][ $zid ][ self::T_OFFICE ]['print'] ) ) {
			self::$refused[ $zid ] = true; // Tried again at the next lookup, after the zone's first read.
			return implode( ', ', self::except_words( $label, array(), array( 'changed' => array(), 'failed' => array() ), array( self::T_OFFICE ) ) );
		}
		$print = (string) ( $s['rules'][ $zid ][ self::T_OFFICE ]['print'] ?? '' );
		if ( '' === $print || self::print_of( $hit ) !== $print ) {
			// Not as DoctorX wrote it or found it at the first read (changed in the dashboard): left alone and noted.
			return implode( ', ', self::except_words( $label, array( self::T_OFFICE ), array( 'changed' => array(), 'failed' => array() ) ) );
		}
		$start = $items;
		if ( '' === $old ) {
			$items[] = $new;
		} elseif ( in_array( $old, self::office_set(), true ) ) {
			if ( '' !== $new && ! in_array( $new, $items, true ) ) {
				$items[] = $new; // The old address is still trusted from another entry: it stays.
			}
		} elseif ( '' === $new || in_array( $new, $items, true ) ) {
			array_splice( $items, $at[0], 1 ); // Taken out (or the new address is in the rule already).
		} else {
			$items[ $at[0] ] = $new;
		}
		if ( $items === $start ) {
			/* translators: %s: zone name */
			return sprintf( __( '%s already holds it', 'doctorx-hardening' ), $label );
		}
		self::follow_undo( $zid, self::T_OFFICE, 'custom', self::restorable( $hit ) );
		$path = $base . '/' . rawurlencode( (string) $p['set']['id'] ) . '/rules/' . rawurlencode( (string) $hit['id'] );
		$rule = self::restorable( $hit );
		if ( ! $items ) {
			$r = self::api( 'DELETE', $path );
		} else {
			$rule['expression'] = '(ip.src in {' . implode( ' ', $items ) . '})';
			$r                  = self::api( 'PATCH', $path, $rule );
		}
		if ( ! $r['success'] ) {
			self::$refused[ $zid ] = true;
			/* translators: 1: zone name, 2: Cloudflare's answer */
			return sprintf( __( '%1$s not changed (%2$s)', 'doctorx-hardening' ), $label, $r['errors'] );
		}
		self::$changed[ $zid ] = true;
		if ( ! $items ) {
			$cut[ $zid ] = 1;
			self::note_rules( $zid, array(), array(), array( self::T_OFFICE ) );
			/* translators: %s: zone name */
			return sprintf( __( '%s: the rule is taken away, it held no other address', 'doctorx-hardening' ), $label );
		}
		self::note_rules( $zid, array( self::answered( $r, self::T_OFFICE, $rule ) ), array( self::T_OFFICE ) );
		/* translators: %s: zone name */
		return sprintf( __( '%s changed', 'doctorx-hardening' ), $label );
	}

	/**
	 * Read a zone's rate limit rules. A token without the right to read them (Cloudflare answers 401 or 403) does not
	 * stop the custom rules: the answer is ok with no rules, and refused. A read DoctorX makes by itself waits after a
	 * refusal (see waits()).
	 *
	 * @param string $zid  Zone.
	 * @param bool   $auto A read DoctorX makes by itself (not the owner's Preview or Apply).
	 * @return array ok (false: try again later), set (array|null), errors, refused (bool).
	 */
	private static function rate_read( $zid, $auto = false ) {
		$r = $auto ? self::auto_phase( $zid, 'rate' ) : self::phase( $zid, 'http_ratelimit' );
		if ( $r['ok'] ) {
			return array( 'ok' => true, 'set' => $r['set'], 'errors' => '', 'refused' => false );
		}
		if ( $r['refused'] ) {
			return array( 'ok' => true, 'set' => null, 'errors' => (string) $r['errors'], 'refused' => true );
		}
		return array( 'ok' => false, 'set' => null, 'errors' => (string) $r['errors'], 'refused' => false );
	}

	/**
	 * What changing addresses does to the DoctorX rules of one zone that leave the trusted addresses out (block,
	 * challenge, probe paths, rate limit), without sending anything. Only the addresses of their lists change: an old
	 * address that is no longer trusted takes the new one's place, or is taken out ($new ''). An address that comes
	 * back ($old '') is put in again. An old address another entry of the trusted list still holds stays. When a list
	 * is left with no address, the part "and not ip.src in {...}" is taken out of the rule, and it comes back as it
	 * was with the address that comes back. A rule whose fingerprint differs from the one DoctorX last wrote (changed
	 * in the dashboard since) is left alone. So is a rule without a fingerprint: in a zone not read yet (see first_read())
	 * it is named in unread, in a zone read since it was not there then (added in the dashboard) and is named in alone.
	 *
	 * @param string     $zid    Zone.
	 * @param array|null $custom The zone's custom ruleset as read (null: none).
	 * @param array|null $rate   The zone's rate limit ruleset as read (null: none or not readable).
	 * @param array[]    $pairs  Each: old address, new address.
	 * @param bool       $office Also the trusted-address rule (the owner's Apply of the old addresses list).
	 * @return array items (each: title, phase, entry, id, before, rule or null to take the rule away, from, to, cut), alone
	 *               (titles), unread (titles).
	 */
	public static function except_plan( $zid, $custom, $rate, array $pairs, $office = false ) {
		$s       = self::store();
		$seen    = isset( $s['rules'][ $zid ] ) && is_array( $s['rules'][ $zid ] ) ? $s['rules'][ $zid ] : array();
		$cuts    = isset( $s['except_cut'][ $zid ] ) && is_array( $s['except_cut'][ $zid ] ) ? $s['except_cut'][ $zid ] : array();
		$trusted = self::office_set();
		$out     = array( 'items' => array(), 'alone' => array(), 'unread' => array() );
		$read    = isset( $s['read'][ $zid ] ) && is_array( $s['read'][ $zid ] ) ? $s['read'][ $zid ] : array();
		$found   = array();
		foreach ( array( 'custom' => $custom, 'rate' => $rate ) as $phase => $set ) {
			if ( ! is_array( $set ) || empty( $set['id'] ) ) {
				continue;
			}
			foreach ( (array) ( $set['rules'] ?? array() ) as $rule ) {
				$t = is_array( $rule ) ? (string) ( $rule['description'] ?? '' ) : '';
				if ( ( ( self::EXCEPT[ $t ] ?? '' ) === $phase || ( $office && 'custom' === $phase && self::T_OFFICE === $t ) ) && ! isset( $found[ $t ] ) && ! empty( $rule['id'] ) ) {
					$found[ $t ] = array( $phase, (string) $set['id'], $rule );
				}
			}
		}
		foreach ( $found as $t => $f ) {
			list( $phase, $entry, $rule ) = $f;
			$expr    = (string) ( $rule['expression'] ?? '' );
			$items   = self::held( $rule );
			$touches = false; // Does the change concern this rule (it holds an old address, or an address comes back)?
			foreach ( $pairs as $pair ) {
				$touches = $touches || '' === (string) $pair[0] || preg_match( '/(?<![0-9a-f:.])' . preg_quote( (string) $pair[0], '/' ) . '(?![0-9a-f:.])/i', $expr );
			}
			if ( null === $items || ( ! empty( $seen[ $t ]['print'] ) && self::print_of( $rule ) !== (string) $seen[ $t ]['print'] ) ) {
				if ( $touches ) {
					$out['alone'][] = $t; // Changed in the dashboard since DoctorX wrote it: left alone and noted.
				}
				continue;
			}
			if ( empty( $seen[ $t ]['print'] ) ) {
				if ( $touches ) {
					$out[ isset( $read[ $phase ] ) ? 'alone' : 'unread' ][] = $t; // No fingerprint: whether it was changed in the dashboard is not known.
				}
				continue;
			}
			$cut   = self::T_OFFICE !== $t && ! $items && isset( $cuts[ $t ] ) ? (string) $cuts[ $t ] : '';
			$start = $items;
			foreach ( $pairs as $pair ) {
				$o = (string) $pair[0];
				$n = (string) $pair[1];
				if ( '' !== $o && in_array( $o, $items, true ) ) {
					if ( in_array( $o, $trusted, true ) ) {
						if ( '' !== $n && ! in_array( $n, $items, true ) ) {
							$items[] = $n; // The old address is still trusted from another entry: it stays.
						}
					} elseif ( '' === $n || in_array( $n, $items, true ) ) {
						array_splice( $items, (int) array_search( $o, $items, true ), 1 );
					} else {
						$items[ (int) array_search( $o, $items, true ) ] = $n;
					}
				} elseif ( '' === $o && '' !== $n && ! in_array( $n, $items, true ) && ( $items || '' !== $cut || ( self::T_OFFICE === $t ) ) ) {
					$items[] = $n;
				}
			}
			$items = array_values( $items );
			if ( $items === $start ) {
				continue;
			}
			$send = self::restorable( $rule );
			$keep = null;
			if ( self::T_OFFICE === $t ) {
				if ( $items ) {
					$send['expression'] = '(ip.src in {' . implode( ' ', $items ) . '})';
				} else {
					$send = null; // A rule needs one address at least: it is taken away.
				}
			} elseif ( ! $items ) {
				$keep               = $expr; // Kept to put the part back as it was when an address comes back.
				$send['expression'] = (string) preg_replace( '/ and not ip\.src in \{[^{}]*\}/', '', $expr );
			} else {
				$base               = '' !== $cut ? $cut : $expr;
				$send['expression'] = (string) preg_replace( '/ and not ip\.src in \{[^{}]*\}/', ' and not ip.src in {' . implode( ' ', $items ) . '}', $base );
			}
			$out['items'][] = array(
				'title'  => $t,
				'phase'  => $phase,
				'entry'  => $entry,
				'id'     => (string) $rule['id'],
				'before' => self::restorable( $rule ),
				'rule'   => $send,
				'from'   => $start,
				'to'     => $items,
				'cut'    => $keep,
			);
		}
		return $out;
	}

	/**
	 * Send what except_plan() planned, rule by rule (PATCH of that one rule, or DELETE of a trusted-address rule left
	 * with no address). What was sent is noted with its fingerprint.
	 *
	 * @param string $zid    Zone.
	 * @param array  $items  From except_plan().
	 * @param bool   $follow A follow by itself: the rules before it go into the follows' shared Undo point.
	 * @return array changed (titles), failed (title => Cloudflare's answer).
	 */
	private static function except_send( $zid, array $items, $follow ) {
		$out  = array( 'changed' => array(), 'failed' => array() );
		$base = '/zones/' . rawurlencode( $zid ) . '/rulesets/';
		foreach ( $items as $it ) {
			if ( $follow ) {
				self::follow_undo( $zid, $it['title'], $it['phase'], $it['before'] );
			}
			$path = $base . rawurlencode( $it['entry'] ) . '/rules/' . rawurlencode( $it['id'] );
			$r    = null === $it['rule'] ? self::api( 'DELETE', $path ) : self::api( 'PATCH', $path, $it['rule'] );
			if ( ! $r['success'] ) {
				$out['failed'][ $it['title'] ] = (string) $r['errors'];
				self::$refused[ $zid ]         = true;
				continue;
			}
			$out['changed'][]      = $it['title'];
			self::$changed[ $zid ] = true;
			$s                     = self::store();
			if ( null === $it['rule'] ) {
				$s['office_cut'][ $zid ] = 1;
				self::save_store( $s );
				self::note_rules( $zid, array(), array(), array( $it['title'] ) );
				continue;
			}
			if ( null !== $it['cut'] ) {
				$s['except_cut'][ $zid ][ $it['title'] ] = $it['cut'];
			} else {
				unset( $s['except_cut'][ $zid ][ $it['title'] ] );
				if ( empty( $s['except_cut'][ $zid ] ) ) {
					unset( $s['except_cut'][ $zid ] );
				}
				if ( empty( $s['except_cut'] ) ) {
					unset( $s['except_cut'] );
				}
			}
			self::save_store( $s );
			self::note_rules( $zid, array( self::answered( $r, $it['title'], $it['rule'] ) ), array( $it['title'] ) );
		}
		return $out;
	}

	/**
	 * What happened to a zone's DoctorX rules, in plain words.
	 *
	 * @param string   $label Zone name.
	 * @param string[] $alone Titles left alone.
	 * @param array    $sent  From except_send().
	 * @param string[] $unread Titles left alone until the zone is read once (see first_read()).
	 * @return string[]
	 */
	private static function except_words( $label, array $alone, array $sent, array $unread = array() ) {
		$out = array();
		if ( $sent['changed'] ) {
			/* translators: 1: zone name, 2: rule titles */
			$out[] = sprintf( __( '%1$s: the trusted addresses changed in %2$s', 'doctorx-hardening' ), $label, implode( ' + ', $sent['changed'] ) );
		}
		foreach ( $alone as $t ) {
			/* translators: 1: zone name, 2: rule title */
			$out[] = sprintf( __( '%1$s: %2$s left alone, it was changed in the dashboard since DoctorX wrote it', 'doctorx-hardening' ), $label, $t );
		}
		foreach ( $unread as $t ) {
			/* translators: 1: zone name, 2: rule title */
			$out[] = sprintf( __( '%1$s: %2$s left alone, the zone was not read yet (it is read once first, then the address follows at the next lookup)', 'doctorx-hardening' ), $label, $t );
		}
		foreach ( $sent['failed'] as $t => $why ) {
			/* translators: 1: zone name, 2: rule title, 3: Cloudflare's answer */
			$out[] = sprintf( __( '%1$s: %2$s not changed (%3$s)', 'doctorx-hardening' ), $label, $t, $why );
		}
		return $out;
	}

	/**
	 * The automatic changes keep one Undo point between them (each rule as it was before the first of them), so they do
	 * not push the owner's own Apply out of the three points a zone keeps.
	 *
	 * @param string     $zid    Zone.
	 * @param string     $title  The rule's title.
	 * @param string     $phase  custom or rate.
	 * @param array|null $before The rule before this change (null: there was none).
	 */
	private static function follow_undo( $zid, $title, $phase, $before ) {
		$last = self::last_undo( $zid );
		$item = array( 'phase' => $phase, 'title' => $title, 'before' => $before );
		if ( is_array( $last ) && ! empty( $last['follow'] ) ) {
			if ( in_array( $title, wp_list_pluck( (array) ( $last['items'] ?? array() ), 'title' ), true ) ) {
				return; // The point already holds this rule as it was before the first change.
			}
			$s = self::store();
			$k = array_key_last( $s['undo'][ $zid ] );
			$s['undo'][ $zid ][ $k ]['items'][] = $item;
			self::save_store( $s );
			return;
		}
		self::keep_undo( $zid, __( 'before a trusted name\'s new address was put in', 'doctorx-hardening' ), array( $item ) );
		$s = self::store();
		$k = array_key_last( $s['undo'][ $zid ] );
		$s['undo'][ $zid ][ $k ]['follow'] = 1;
		self::save_store( $s );
	}

	/* ------------------------------------------------------------------ old addresses still in the DoctorX rules */

	/**
	 * The DoctorX rules that still let an old address of a trusted name through, as last read or written (nothing is
	 * asked of Cloudflare): the address is no longer trusted, but the rule leaves it out of its block, challenge or
	 * rate limit (or lets it through, for the trusted-address rule).
	 *
	 * @return array[] zone, title, old, name, new ('' when the name has no address of that kind now).
	 */
	public static function stale() {
		if ( ! class_exists( 'DoctorX_Hardening_Trusted_Names', false ) ) {
			return array();
		}
		$former = DoctorX_Hardening_Trusted_Names::former();
		if ( ! $former ) {
			return array();
		}
		$s       = self::store();
		$trusted = self::office_set();
		$out     = array();
		foreach ( isset( $s['rules'] ) && is_array( $s['rules'] ) ? $s['rules'] : array() as $zid => $rules ) {
			foreach ( (array) $rules as $title => $rec ) {
				foreach ( (array) ( $rec['set'] ?? array() ) as $ip ) {
					if ( isset( $former[ $ip ] ) && ! in_array( $ip, $trusted, true ) ) {
						$out[] = array(
							'zone'  => (string) $zid,
							'title' => (string) $title,
							'old'   => (string) $ip,
							'name'  => $former[ $ip ]['name'],
							'new'   => $former[ $ip ]['new'],
						);
					}
				}
			}
		}
		return $out;
	}

	/**
	 * The difference that takes the old addresses out of the DoctorX rules of stale(), zone by zone, without changing
	 * anything. Only the zones that stale() names are read.
	 *
	 * @return array zones (id => items, alone, error), digest.
	 */
	public static function stale_preview() {
		$pairs = array();
		$zids  = array();
		foreach ( self::stale() as $row ) {
			$pairs[ $row['zone'] ][ $row['old'] ] = array( $row['old'], $row['new'] );
			$zids[ $row['zone'] ]                 = true;
		}
		$out  = array( 'zones' => array(), 'digest' => '' );
		$read = array();
		foreach ( array_keys( $zids ) as $zid ) {
			$zid = (string) $zid;
			$p   = self::phase( $zid, 'http_request_firewall_custom' );
			$r   = $p['ok'] ? self::rate_read( $zid ) : array( 'ok' => false, 'set' => null, 'errors' => '', 'refused' => false );
			if ( ! $p['ok'] || ! $r['ok'] ) {
				$out['zones'][ $zid ] = array( 'items' => array(), 'alone' => array(), 'error' => (string) ( $p['ok'] ? $r['errors'] : $p['errors'] ) );
				$read[ $zid ]         = 'error';
				continue;
			}
			$rules = array_merge( (array) ( $p['set']['rules'] ?? array() ), (array) ( $r['set']['rules'] ?? array() ) );
			$new   = array_diff( $r['refused'] ? array( 'custom' ) : array( 'custom', 'rate' ), array_keys( self::read_kinds( $zid ) ) );
			if ( $new ) {
				self::was_read( $zid, $rules, array(), $new ); // The owner's Preview is the zone's first read.
			} else {
				self::note_rules( $zid, $rules );
			}
			$plan                 = self::except_plan( $zid, $p['set'], $r['set'], array_values( $pairs[ $zid ] ), true );
			$out['zones'][ $zid ] = array( 'items' => $plan['items'], 'alone' => $plan['alone'], 'error' => $r['refused'] ? (string) $r['errors'] : '' );
			$read[ $zid ]         = array( $p['set'], $r['set'] );
		}
		$out['digest'] = md5( (string) wp_json_encode( array( $read, $out['zones'], self::office_set() ) ) );
		return $out;
	}

	/**
	 * Apply what stale_preview() showed. The zones are read again: when any of them is not as it was at the preview,
	 * nothing is sent. What each zone's rules were is kept first, for that zone's Undo. Each changed zone is written to
	 * the activity record.
	 *
	 * @param string $digest The preview's digest.
	 * @return array|WP_Error done (zone id => titles), failed (zone id => text).
	 */
	public static function stale_apply( $digest ) {
		$now = self::stale_preview();
		if ( ! hash_equals( (string) $now['digest'], (string) $digest ) ) {
			return new WP_Error( 'drx_cf_changed', __( 'A zone\'s rules or the trusted addresses changed after the preview. Nothing was sent. Look at the new preview below.', 'doctorx-hardening' ) );
		}
		$zones  = self::zones();
		$names  = is_wp_error( $zones ) ? array() : array_flip( $zones );
		$done   = array();
		$failed = array();
		foreach ( $now['zones'] as $zid => $z ) {
			$zid = (string) $zid;
			if ( ! $z['items'] ) {
				continue;
			}
			$undo = array();
			foreach ( $z['items'] as $it ) {
				$undo[] = array( 'phase' => $it['phase'], 'title' => $it['title'], 'before' => $it['before'] );
			}
			self::keep_undo( $zid, __( 'before the old addresses were taken out of the DoctorX rules', 'doctorx-hardening' ), $undo );
			$sent = self::except_send( $zid, $z['items'], false );
			if ( $sent['changed'] ) {
				$done[ $zid ] = $sent['changed'];
			}
			if ( $sent['failed'] ) {
				$why = array();
				foreach ( $sent['failed'] as $t => $e ) {
					$why[] = $t . ': ' . $e;
				}
				$failed[ $zid ] = implode( ' + ', $why );
			}
			$words = self::except_words( isset( $names[ $zid ] ) ? (string) $names[ $zid ] : $zid, $z['alone'], $sent );
			if ( $words ) {
				do_action(
					'doctorx_hardening_activity_log',
					'Cloudflare: the old addresses of the trusted names were taken out of the DoctorX rules (Apply). {cloudflare}',
					array(
						'cloudflare' => implode( ', ', $words ) . '.',
						'_initiator' => 'wp',
					),
					'notice',
					'DoctorXSignInGuard'
				);
			}
		}
		return array( 'done' => $done, 'failed' => $failed );
	}

	/* ------------------------------------------------------------------ forgetting changed pages */

	public static function init_purge() {
		add_action( 'transition_post_status', array( __CLASS__, 'post_changed' ), 99, 3 );
		add_action( 'doctorx_cache_purge_urls', array( __CLASS__, 'purge_urls' ) );
		add_action( 'shutdown', array( __CLASS__, 'purge_queued' ) );
	}

	/** @var string[] Addresses to forget at the end of this request. */
	private static $queue = array();

	/** A published entry changed (or stopped being published): its address, the home page and the feed. */
	public static function post_changed( $new, $old, $post ) {
		if ( ! ( $post instanceof WP_Post ) || ( 'publish' !== $new && 'publish' !== $old ) || wp_is_post_revision( $post ) ) {
			return;
		}
		$type = get_post_type_object( $post->post_type );
		if ( ! $type || empty( $type->public ) ) {
			return;
		}
		self::$queue = array_merge( self::$queue, array( (string) get_permalink( $post ), home_url( '/' ), (string) get_feed_link() ) );
	}

	/**
	 * Forget addresses at Cloudflare (for feeds or other plugins: do_action( 'doctorx_cache_purge_urls', $urls )).
	 *
	 * @param string[] $urls Addresses.
	 */
	public static function purge_urls( $urls ) {
		self::$queue = array_merge( self::$queue, array_map( 'strval', (array) $urls ) );
	}

	/** At the end of the request, in groups of 30 (Cloudflare's limit per call). */
	public static function purge_queued() {
		$urls        = array_values( array_unique( array_filter( self::$queue ) ) );
		self::$queue = array();
		if ( ! $urls || ! self::connected() ) {
			return;
		}
		$zone = self::site_zone();
		if ( '' === $zone ) {
			return;
		}
		foreach ( array_chunk( $urls, 30 ) as $chunk ) {
			$r = self::api( 'POST', '/zones/' . rawurlencode( $zone ) . '/purge_cache', array( 'files' => $chunk ) );
			self::note_purge( $r['success'] ? '' : $r['errors'], count( $chunk ) );
		}
	}

	/**
	 * Forget everything this site's zone keeps (the Command Center's "Empty caches" button asks for this).
	 *
	 * @return array ok, said.
	 */
	public static function purge_all() {
		if ( self::connected() && ! DoctorX_Hardening_Activity_Forward::may_send() ) {
			return array( 'ok' => false, 'said' => __( 'This website is set up not to send to outside services (DOCTORX_HARDENING_MAY_CONNECT), so Cloudflare was not asked.', 'doctorx-hardening' ) );
		}
		$zone = self::connected() ? self::site_zone() : '';
		if ( '' === $zone ) {
			return array( 'ok' => false, 'said' => __( 'Cloudflare: not connected for this site.', 'doctorx-hardening' ) );
		}
		$r = self::api( 'POST', '/zones/' . rawurlencode( $zone ) . '/purge_cache', array( 'purge_everything' => true ) );
		self::note_purge( $r['success'] ? '' : $r['errors'], -1 );
		return array( 'ok' => $r['success'], 'said' => $r['success'] ? __( 'Cloudflare: everything forgotten.', 'doctorx-hardening' ) : sprintf( /* translators: %s: error */ __( 'Cloudflare refused: %s', 'doctorx-hardening' ), $r['errors'] ) );
	}

	private static function note_purge( $error, $n ) {
		$s = self::store();
		$s['purged'] = array( 'at' => time(), 'n' => (int) $n, 'error' => (string) $error );
		self::save_store( $s );
	}

	/* ------------------------------------------------------------------ the probe ban list at the edge */

	/**
	 * Send the addresses the probe ban holds now to the site's zone as IP access rules (managed challenge), and
	 * take away the ones this plugin sent that ended. With $apply false: what would be added and removed.
	 *
	 * @return array|WP_Error add (ips), remove (ips), done, failed.
	 */
	public static function sync_bans( $apply = false ) {
		$zone = self::site_zone();
		if ( '' === $zone ) {
			return new WP_Error( 'drx_cf', __( 'No zone of the token matches this site\'s address.', 'doctorx-hardening' ) );
		}
		$path = '/zones/' . rawurlencode( $zone ) . '/firewall/access_rules/rules';
		$r    = self::api( 'GET', $path . '?per_page=100&notes=' . rawurlencode( 'doctorx-probe-ban' ) );
		if ( ! $r['success'] ) {
			return new WP_Error( 'drx_cf', $r['errors'] );
		}
		$there = array();
		foreach ( (array) $r['result'] as $rule ) {
			if ( 0 === strpos( (string) ( $rule['notes'] ?? '' ), 'doctorx-probe-ban' ) && isset( $rule['configuration']['value'] ) ) {
				$there[ (string) $rule['configuration']['value'] ] = (string) $rule['id'];
			}
		}
		$want   = array();
		foreach ( DoctorX_Hardening_Probe_Ban::current() as $key => $ban ) {
			// A ban made before its address went on the trusted list is not sent: every Cloudflare rule leaves the trusted
			// addresses out (an IPv6 ban is a /64: none that holds a trusted address either).
			$spare = DoctorX_Hardening_Guard::in_list( explode( '/', (string) $key, 2 )[0], DoctorX_Hardening_Guard::trusted_text() );
			foreach ( preg_split( '/[\s,]+/', DoctorX_Hardening_Guard::trusted_text(), -1, PREG_SPLIT_NO_EMPTY ) as $item ) {
				$spare = $spare || ( false !== strpos( (string) $key, '/' ) && DoctorX_Hardening_Guard::in_list( explode( '/', $item, 2 )[0], (string) $key ) );
			}
			if ( ! $spare ) {
				$want[ $key ] = $ban;
			}
		}
		$add    = array_values( array_diff( array_keys( $want ), array_keys( $there ) ) );
		$remove = array_values( array_diff( array_keys( $there ), array_keys( $want ) ) );
		$out    = array( 'add' => $add, 'remove' => $remove, 'done' => 0, 'failed' => array() );
		if ( ! $apply ) {
			return $out;
		}
		foreach ( array_slice( $add, 0, 50 ) as $ip ) {
			$res = self::api( 'POST', $path, array( 'mode' => 'managed_challenge', 'configuration' => array( 'target' => false !== strpos( $ip, '/' ) ? 'ip_range' : ( false !== strpos( $ip, ':' ) ? 'ip6' : 'ip' ), 'value' => $ip ), 'notes' => 'doctorx-probe-ban ' . wp_date( 'Y-m-d' ) ) );
			$res['success'] ? ++$out['done'] : ( $out['failed'][] = $ip . ': ' . $res['errors'] );
		}
		foreach ( $remove as $ip ) {
			$res = self::api( 'DELETE', $path . '/' . rawurlencode( $there[ $ip ] ) );
			$res['success'] ? ++$out['done'] : ( $out['failed'][] = $ip . ': ' . $res['errors'] );
		}
		return $out;
	}
}
