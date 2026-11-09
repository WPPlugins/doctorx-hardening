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
		unset( $s['zones'] );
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
	 * @param array $opt hosts (string[]), xmlrpc (bool), probe2 (bool), rate (bool).
	 * @return array custom (rules), rate (rule|null).
	 */
	public static function wanted( array $opt ) {
		$hosts = array_values( array_filter( array_map( 'strtolower', (array) ( $opt['hosts'] ?? array() ) ) ) );
		$scope = $hosts ? '(http.host in {' . implode( ' ', array_map( array( __CLASS__, 'lit' ), $hosts ) ) . '})' : '(true)';
		$office = self::office_set();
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
		$r = self::api( 'GET', '/zones/' . rawurlencode( $zone_id ) . '/rulesets/phases/' . rawurlencode( $phase ) . '/entrypoint' );
		if ( $r['success'] ) {
			return array( 'ok' => true, 'set' => is_array( $r['result'] ) ? $r['result'] : array( 'rules' => array() ), 'errors' => '' );
		}
		if ( $r['missing'] ) {
			return array( 'ok' => true, 'set' => null, 'errors' => '' );
		}
		return array( 'ok' => false, 'set' => null, 'errors' => $r['errors'] );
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
				$r = self::api( 'POST', $z . rawurlencode( (string) $set['id'] ) . '/rules', $before );
			} else {
				$r = self::api( 'PATCH', $z . rawurlencode( (string) $set['id'] ) . '/rules/' . rawurlencode( (string) $now['id'] ), $before );
			}
			if ( $r['success'] ) {
				$done[] = $title;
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
			if ( 0 === strpos( $d, self::MARK ) && ! isset( $have[ $d ] ) ) {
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
			} else {
				$out['failed'][] = $rule['description'] . ': ' . $r['errors'];
			}
		}
		return $out;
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
