<?php
/**
 * Content-Security-Policy reports, to gather evidence before anybody enforces a policy (off until switched on).
 *
 * Switched on, the site's pages carry a Content-Security-Policy-Report-Only header: browsers load and run everything
 * exactly as before and only report what a policy would have blocked. The policy is a starting policy built from what
 * the site's own pages load, which the owner can edit (its words are checked before they are saved). Reports go to a
 * REST route of the site, which takes only the browsers' own report shapes, small bodies and a few reports a minute
 * from one address. What is kept: the day, the directive, the origin of what was blocked (or a word such as "inline"),
 * the page's path without its query, a short browser family and a count. Never a full address with its query, never
 * the visitor's address, never the whole user agent. Each day's counts are one setting of the site (not loaded with the
 * others), and days older than 30 go daily.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Csp {

	/** Settings: on (0/1), policy (text), built (unix time of the last starting policy). */
	const OPTION = 'doctorx_hardening_csp';

	/** One day's counts: this name and the day (Ymd, UTC). */
	const DAY = 'doctorx_hardening_csp_day_';

	/** The days that have counts (a list of Ymd). */
	const DAYS = 'doctorx_hardening_csp_days';

	/** Held while one request counts its reports (and LOCK . '_at': when it was taken). */
	const LOCK = 'doctorx_hardening_csp_lock';

	const TAB       = 'csp';
	const NS        = 'doctorx-hardening/v1';
	const ROUTE     = '/csp-report';
	const GROUP     = 'drxh-csp';
	const KEEP_DAYS = 30;

	/** Largest report body taken, in bytes (one report is well under 2 KB, a batch of the Reporting API a few). */
	const MAX_BODY = 16384;

	/** Reports taken from one address (IPv6: its /64) in RATE_WINDOW seconds. */
	const RATE_MAX    = 30;
	const RATE_WINDOW = 60;

	/** Rows of one day at most: past that only rows already there are counted up (a flood of made-up origins stops here). */
	const DAY_ROWS = 500;

	/** Reports in one batch of the Reporting API that are read. */
	const BATCH_MAX = 20;

	/** The longest policy kept. */
	const MAX_POLICY = 4000;

	/** Fetch directives and the others a Report-Only policy acts on. */
	const DIRECTIVES = array( 'default-src', 'script-src', 'script-src-elem', 'script-src-attr', 'style-src', 'style-src-elem', 'style-src-attr', 'img-src', 'font-src', 'connect-src', 'media-src', 'object-src', 'frame-src', 'child-src', 'worker-src', 'manifest-src', 'form-action', 'frame-ancestors', 'base-uri' );

	/** Words a report gives instead of an address for what was blocked. */
	const WORDS = array( 'inline', 'eval', 'wasm-eval', 'data', 'blob', 'self', 'trusted-types-policy', 'trusted-types-sink' );

	public static function init() {
		add_action( 'doctorx_hardening_daily', array( __CLASS__, 'purge' ) );
		if ( ! self::on() ) {
			if ( self::has_data() ) {
				self::privacy_hooks(); // Reports kept from before it was switched off, until they are 30 days old.
			}
			return; // Off: no header, no route.
		}
		// Late, just before the theme draws the page: a page that another plugin draws by itself and stops (the e-sign
		// portal, a client's documents) gets no report header, and a page that already has a policy of its own is seen.
		add_action( 'template_redirect', array( __CLASS__, 'send_header' ), PHP_INT_MAX );
		add_action( 'rest_api_init', array( __CLASS__, 'routes' ) );
		add_filter( 'wpsc_known_headers', array( __CLASS__, 'cache_keeps' ) ); // WP Super Cache keeps these headers with a page.
		self::privacy_hooks();
	}

	/**
	 * Filter wpsc_known_headers: a page WP Super Cache keeps also keeps its report header (by default it keeps only the
	 * enforcing Content-Security-Policy).
	 *
	 * @param string[] $known Header names.
	 * @return string[]
	 */
	public static function cache_keeps( $known ) {
		return array_merge( (array) $known, array( 'Content-Security-Policy-Report-Only', 'Reporting-Endpoints' ) );
	}

	/**
	 * Empty the page caches after the switch or the policy changed, so a kept page does not go on sending the old
	 * header (WP Super Cache, W3 Total Cache and LiteSpeed Cache; another cache is named on the screen).
	 *
	 * @return string[] The names of the caches emptied.
	 */
	public static function empty_page_caches() {
		$done = array();
		if ( function_exists( 'wp_cache_clear_cache' ) ) {
			wp_cache_clear_cache( is_multisite() ? get_current_blog_id() : 0 );
			$done[] = 'WP Super Cache';
		}
		if ( function_exists( 'w3tc_pgcache_flush' ) ) {
			w3tc_pgcache_flush(); // Its page cache only.
			$done[] = 'W3 Total Cache';
		}
		if ( class_exists( '\\LiteSpeed\\Purge', false ) && method_exists( '\\LiteSpeed\\Purge', 'purge_all_lscache' ) ) {
			\LiteSpeed\Purge::purge_all_lscache(); // Its pages only: purge_all() also empties its object cache, OPcache, CSS and JS.
			$done[] = 'LiteSpeed Cache';
		}
		return $done;
	}

	/**
	 * The plugin is switched off: empty the page caches of each site whose pages carry the report header, so kept pages
	 * stop sending it. Switched off for a whole network, that is every site of it with reports on.
	 *
	 * @param bool $network_wide Switched off for the whole network.
	 */
	public static function deactivated( $network_wide = false ) {
		if ( ! $network_wide || ! is_multisite() ) {
			if ( self::on() ) {
				self::empty_page_caches();
			}
			return;
		}
		foreach ( get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) as $site_id ) {
			switch_to_blog( (int) $site_id );
			if ( self::on() ) {
				self::empty_page_caches();
			}
			restore_current_blog();
		}
	}

	private static function privacy_hooks() {
		add_filter( 'wp_privacy_personal_data_exporters', array( __CLASS__, 'exporters' ) );
		if ( is_admin() ) {
			add_action( 'admin_init', array( __CLASS__, 'policy_text' ) );
		}
	}

	/** @return array on, policy, built. */
	public static function settings() {
		$s = get_option( self::OPTION, array() );
		$s = is_array( $s ) ? $s : array();
		return array(
			'on'     => empty( $s['on'] ) ? 0 : 1,
			'policy' => isset( $s['policy'] ) && is_string( $s['policy'] ) ? $s['policy'] : '',
			'built'  => isset( $s['built'] ) ? (int) $s['built'] : 0,
		);
	}

	/** @param array $changes Keys of settings() to change. */
	public static function save( array $changes ) {
		update_option( self::OPTION, array_merge( self::settings(), array_intersect_key( $changes, self::settings() ) ), false );
	}

	/** @return bool Switched on and a policy is set. */
	public static function on() {
		$s = self::settings();
		return 1 === $s['on'] && '' !== $s['policy'];
	}

	/** @return string[] The days that have counts (Ymd). */
	public static function days() {
		$d = get_option( self::DAYS, array() );
		return is_array( $d ) ? array_values( array_filter( array_map( 'strval', $d ), static function ( $x ) {
			return (bool) preg_match( '/^\d{8}$/', $x );
		} ) ) : array();
	}

	/** @return bool Counts are kept for at least one day. */
	public static function has_data() {
		return array() !== self::days();
	}

	/**
	 * One day's counts.
	 *
	 * @param string $day Ymd.
	 * @return array[] Rows: directive, origin, path, family, hits.
	 */
	public static function day_rows( $day ) {
		$rows = get_option( self::DAY . $day, array() );
		return is_array( $rows ) ? array_values( array_filter( $rows, 'is_array' ) ) : array();
	}

	/** Remove every count (the screen's button, and uninstall). */
	public static function forget_all() {
		foreach ( self::days() as $day ) {
			delete_option( self::DAY . $day );
		}
		delete_option( self::DAYS );
	}

	/* ------------------------------------------------------------------ the header */

	/** @return string The address reports go to. */
	public static function report_url() {
		return rest_url( self::NS . self::ROUTE );
	}

	/**
	 * Whether this page may name a report-to group. Browsers read the Reporting-Endpoints header on HTTPS pages only,
	 * and Chromium sends nothing to report-uri once report-to is named: a page over plain HTTP names report-uri alone.
	 *
	 * @return bool
	 */
	public static function with_report_to() {
		return is_ssl() && 0 === stripos( self::report_url(), 'https://' );
	}

	/**
	 * What pages send with these settings ('' for nothing), to tell whether a save changed the header.
	 *
	 * @param array $s settings().
	 * @return string
	 */
	public static function header_value_of( array $s ) {
		return 1 === $s['on'] && '' !== $s['policy'] ? self::check_policy( $s['policy'] )['policy'] : '';
	}

	/** @return string The header's value: the owner's policy with report-uri (and on HTTPS pages report-to) added. */
	public static function header_value() {
		$policy = self::check_policy( self::settings()['policy'] );
		if ( '' === $policy['policy'] ) {
			return '';
		}
		return $policy['policy'] . '; report-uri ' . self::report_url() . ( self::with_report_to() ? '; report-to ' . self::GROUP : '' );
	}

	/**
	 * Action template_redirect (last): pages of the site (not feeds) carry the Report-Only header. Never an enforcing
	 * one. A page that already carries a Content-Security-Policy of its own (another plugin's special page) is left as
	 * it is: reports from it would mix that page's own rules into the evidence of the site's policy.
	 */
	public static function send_header() {
		if ( headers_sent() || is_admin() || is_feed() || self::page_has_policy() ) {
			return;
		}
		$value = self::header_value();
		if ( '' === $value ) {
			return;
		}
		// Added beside a report-only policy or report addresses another plugin already sent, not in their place.
		header( 'Content-Security-Policy-Report-Only: ' . $value, false );
		if ( self::with_report_to() ) {
			header( 'Reporting-Endpoints: ' . self::GROUP . '="' . self::report_url() . '"', false );
		}
	}

	/** @return bool This answer already carries an enforcing Content-Security-Policy header. */
	public static function page_has_policy() {
		foreach ( headers_list() as $h ) {
			if ( 0 === stripos( ltrim( $h ), 'content-security-policy:' ) ) {
				return true;
			}
		}
		return false;
	}

	/* ------------------------------------------------------------------ the policy and its words */

	/**
	 * Check a policy's words, and give it back written the plain way.
	 *
	 * @param string $text What the owner typed (directives separated by semicolons).
	 * @return array policy (string, '' when nothing usable is left), errors (string[]).
	 */
	public static function check_policy( $text ) {
		// A new line ends a directive, as a semicolon does (the screen shows one directive per line).
		$text   = trim( str_replace( array( "\r\n", "\r", "\n", "\t" ), array( ';', ';', ';', ' ' ), (string) $text ) );
		$errors = array();
		if ( strlen( $text ) > self::MAX_POLICY ) {
			/* translators: %d: number of characters */
			return array( 'policy' => '', 'errors' => array( sprintf( __( 'The policy is longer than %d characters.', 'doctorx-hardening' ), self::MAX_POLICY ) ) );
		}
		if ( preg_match( '/[^\x20-\x7e]/', $text ) ) {
			return array( 'policy' => '', 'errors' => array( __( 'The policy may hold only plain letters, digits and signs (no accented letters or other characters).', 'doctorx-hardening' ) ) );
		}
		if ( false !== strpos( $text, ',' ) ) {
			$errors[] = __( 'A comma starts a second policy in this header: use a space between sources and a semicolon between directives.', 'doctorx-hardening' );
			return array( 'policy' => '', 'errors' => $errors );
		}
		$out  = array();
		$seen = array();
		foreach ( explode( ';', $text ) as $part ) {
			$words = preg_split( '/\s+/', trim( $part ), -1, PREG_SPLIT_NO_EMPTY );
			if ( ! $words ) {
				continue;
			}
			$name = strtolower( array_shift( $words ) );
			if ( in_array( $name, array( 'report-uri', 'report-to' ), true ) ) {
				continue; // Added by the plugin itself.
			}
			if ( in_array( $name, array( 'upgrade-insecure-requests', 'block-all-mixed-content', 'sandbox', 'require-trusted-types-for', 'trusted-types' ), true ) ) {
				/* translators: %s: directive name */
				$errors[] = sprintf( __( '%s is left out: this collector only gathers reports about sources.', 'doctorx-hardening' ), $name );
				continue;
			}
			if ( ! in_array( $name, self::DIRECTIVES, true ) ) {
				/* translators: %s: what was typed */
				$errors[] = sprintf( __( '"%s" is not a directive this collector knows.', 'doctorx-hardening' ), $name );
				continue;
			}
			if ( isset( $seen[ $name ] ) ) {
				/* translators: %s: directive name */
				$errors[] = sprintf( __( '%s is given twice: browsers read only the first.', 'doctorx-hardening' ), $name );
				continue;
			}
			$seen[ $name ] = 1;
			$good          = array();
			foreach ( $words as $w ) {
				$ok = self::source_ok( $w );
				if ( '' === $ok ) {
					/* translators: 1: what was typed, 2: directive name */
					$errors[] = sprintf( __( '"%1$s" in %2$s is not a source browsers understand.', 'doctorx-hardening' ), $w, $name );
					continue;
				}
				if ( ! in_array( $ok, $good, true ) ) {
					$good[] = $ok;
				}
			}
			if ( in_array( "'none'", $good, true ) && count( $good ) > 1 ) {
				/* translators: %s: directive name */
				$errors[] = sprintf( __( "'none' in %s stands alone: the other sources beside it were left out.", 'doctorx-hardening' ), $name );
				$good     = array( "'none'" );
			}
			if ( ! $good ) {
				/* translators: %s: directive name */
				$errors[] = sprintf( __( '%s has no source and was left out.', 'doctorx-hardening' ), $name );
				continue;
			}
			$out[] = $name . ' ' . implode( ' ', $good );
		}
		if ( ! $out && ! $errors && '' !== $text ) {
			$errors[] = __( 'No directive was found.', 'doctorx-hardening' );
		}
		return array( 'policy' => implode( '; ', $out ), 'errors' => $errors );
	}

	/**
	 * One source of a directive.
	 *
	 * @param string $w The word.
	 * @return string The word as written in the header (keywords in lower case), '' when browsers would not read it.
	 */
	public static function source_ok( $w ) {
		$w = (string) $w;
		$l = strtolower( $w );
		if ( in_array( $l, array( "'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'", "'strict-dynamic'", "'unsafe-hashes'", "'report-sample'", "'wasm-unsafe-eval'", "'inline-speculation-rules'" ), true ) ) {
			return $l;
		}
		if ( preg_match( "/^'nonce-[A-Za-z0-9+\/_=-]{8,}'$/", $w ) || preg_match( "/^'sha(256|384|512)-[A-Za-z0-9+\/_=-]{20,}'$/", $w ) ) {
			return $w;
		}
		if ( '*' === $w ) {
			return '*';
		}
		if ( preg_match( '/^[a-z][a-z0-9+.-]*:$/i', $w ) ) {
			return $l; // A scheme: https: data: blob: wss:
		}
		// A host: optional scheme, a name (its first label may be *), optional port, optional path.
		if ( preg_match( '#^(?:[a-z][a-z0-9+.-]*://)?(?:\*\.)?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*(?::(?:\d{1,5}|\*))?(?:/[A-Za-z0-9._~!$&()*+=:@%/-]*)?$#i', $w ) && false === strpos( $w, "'" ) ) {
			return $w;
		}
		return '';
	}

	/**
	 * A starting policy from the pages of a site: every origin each kind of thing is loaded from.
	 *
	 * @param string[] $pages HTML of the site's pages.
	 * @param string   $home  The site's home address (what counts as 'self').
	 * @return string The policy.
	 */
	public static function build_policy( array $pages, $home ) {
		$self = self::origin_of( (string) $home );
		$set  = array(
			'default-src' => array( "'self'" ),
			'script-src'  => array( "'self'" ),
			'style-src'   => array( "'self'" ),
			'img-src'     => array( "'self'", 'data:' ),
			'font-src'    => array( "'self'", 'data:' ),
			'connect-src' => array( "'self'" ),
			'media-src'   => array( "'self'" ),
			'frame-src'   => array( "'self'" ),
			'form-action' => array( "'self'" ),
			'object-src'  => array( "'none'" ),
			'base-uri'    => array( "'self'" ),
		);
		$add  = static function ( $dir, $url ) use ( &$set, $self, $home ) {
			if ( ! isset( $set[ $dir ] ) ) {
				$set[ $dir ] = array();
			}
			$o = "'self'" === $url ? "'self'" : ( preg_match( '#^https?://\*\.[a-z0-9.-]+(?::\d+)?$#', (string) $url ) ? (string) $url : DoctorX_Hardening_Csp::origin_of( $url, $home ) );
			if ( '' === $o ) {
				return;
			}
			$o = $o === $self ? "'self'" : $o;
			if ( ! in_array( $o, $set[ $dir ], true ) ) {
				$set[ $dir ][] = $o;
			}
		};
		foreach ( $pages as $html ) {
			// WordPress's own HTML reader: every tag with its attributes, entities decoded.
			$tags = new WP_HTML_Tag_Processor( (string) $html );
			while ( $tags->next_tag() ) {
				$tag = (string) $tags->get_tag();
				$at  = static function ( $name ) use ( $tags ) {
					$v = $tags->get_attribute( $name );
					return is_string( $v ) ? $v : '';
				};
				$src = $at( 'src' );
				// Text inside a tag can be read from WordPress 6.5 (before that an inline script or style counts as soon as its tag is there).
				$text = method_exists( $tags, 'get_modifiable_text' ) ? (string) $tags->get_modifiable_text() : 'x';
				switch ( $tag ) {
					case 'SCRIPT':
						$type = strtolower( $at( 'type' ) );
						if ( '' !== $src ) {
							$add( 'script-src', $src );
							foreach ( self::loads_more( $src ) as $more ) {
								$add( $more[0], $more[1] );
							}
						} elseif ( '' !== trim( $text ) && ! in_array( $type, array( 'application/ld+json', 'application/json' ), true ) && ! in_array( "'unsafe-inline'", $set['script-src'], true ) ) {
							$set['script-src'][] = "'unsafe-inline'";
						}
						// Map tiles a script asks for by itself: their address pattern ({z}/{x}/{y}) is in the page's script data.
						foreach ( self::tile_templates( $text ) as $tiles ) {
							$add( 'img-src', $tiles );
						}
						// WordPress's emoji check runs in a worker made from a blob.
						if ( 'wp-emoji-settings' === $at( 'id' ) || false !== strpos( $text, '_wpemojiSettings' ) ) {
							$add( 'worker-src', "'self'" );
							$add( 'worker-src', 'blob:' );
						}
						break;
					case 'STYLE':
						if ( ! in_array( "'unsafe-inline'", $set['style-src'], true ) ) {
							$set['style-src'][] = "'unsafe-inline'";
						}
						// Fonts and pictures named in the page's own style block.
						if ( preg_match_all( '/url\(\s*["\']?([^"\')\s]+)/i', $text, $urls ) ) {
							foreach ( $urls[1] as $u ) {
								$add( preg_match( '/\.(woff2?|ttf|otf|eot)(\?|#|$)/i', $u ) ? 'font-src' : 'img-src', $u );
							}
						}
						break;
					case 'IMG':
						foreach ( array_merge( array( $src ), self::srcset( $at( 'srcset' ) ) ) as $u ) {
							$add( 'img-src', $u );
						}
						break;
					case 'IFRAME':
					case 'EMBED':
						$add( 'frame-src', $src );
						break;
					case 'VIDEO':
					case 'AUDIO':
					case 'TRACK':
						$add( 'media-src', $src );
						break;
					case 'SOURCE':
						$set_of = $at( 'srcset' );
						foreach ( array_merge( array( $src ), self::srcset( $set_of ) ) as $u ) {
							$add( '' !== $set_of ? 'img-src' : 'media-src', $u );
						}
						break;
					case 'FORM':
						$add( 'form-action', $at( 'action' ) );
						break;
					case 'LINK':
						$href = $at( 'href' );
						$rel  = strtolower( $at( 'rel' ) );
						$as   = strtolower( $at( 'as' ) );
						if ( false !== strpos( $rel, 'stylesheet' ) || 'style' === $as ) {
							$add( 'style-src', $href );
							if ( 'fonts.googleapis.com' === (string) wp_parse_url( $href, PHP_URL_HOST ) ) {
								$add( 'font-src', 'https://fonts.gstatic.com/' );
							}
						} elseif ( 'font' === $as ) {
							$add( 'font-src', $href );
						} elseif ( 'script' === $as || false !== strpos( $rel, 'modulepreload' ) ) {
							$add( 'script-src', $href );
						} elseif ( 'image' === $as || false !== strpos( $rel, 'icon' ) ) {
							$add( 'img-src', $href );
						}
						break;
				}
				// A player a script puts in the page later (a video after play): its address waits in a data- attribute.
				foreach ( (array) $tags->get_attribute_names_with_prefix( 'data-' ) as $name ) {
					$v = $at( $name );
					if ( preg_match( '#^(?:https?:)?//(?:www\.)?(?:youtube-nocookie\.com|youtube\.com|player\.vimeo\.com)/#i', $v ) ) {
						$add( 'frame-src', $v );
					} elseif ( in_array( $tag, array( 'IMG', 'SOURCE' ), true ) && preg_match( '/src(set)?$/', $name ) ) {
						foreach ( self::srcset( $v ) as $u ) {
							$add( 'img-src', $u ); // A picture that loads when it comes into view (data-src, data-srcset).
						}
					}
				}
				if ( is_string( $tags->get_attribute( 'style' ) ) && ! in_array( "'unsafe-inline'", $set['style-src'], true ) ) {
					$set['style-src'][] = "'unsafe-inline'";
				}
			}
		}
		$parts = array();
		foreach ( $set as $dir => $srcs ) {
			$parts[] = $dir . ' ' . implode( ' ', $srcs );
		}
		return implode( '; ', $parts );
	}

	/**
	 * What a spam check script loads by itself after it runs: its box, in a frame from the script's own website
	 * (Cloudflare Turnstile and Google reCAPTCHA, known by the path of their script), and for hCaptcha its frames,
	 * styles and checks from its own names.
	 *
	 * @param string $src The script's address.
	 * @return array[] directive and source pairs.
	 */
	public static function loads_more( $src ) {
		$src  = (string) $src;
		$path = (string) wp_parse_url( $src, PHP_URL_PATH );
		$host = strtolower( (string) wp_parse_url( $src, PHP_URL_HOST ) );
		if ( preg_match( '#^/(turnstile|recaptcha)/#', $path ) ) {
			return array( array( 'frame-src', self::origin_of( $src ) ) );
		}
		if ( 'hcaptcha.com' === $host || 'js.hcaptcha.com' === $host ) {
			$out = array();
			foreach ( array( 'script-src', 'frame-src', 'style-src', 'connect-src' ) as $dir ) {
				$out[] = array( $dir, 'https://hcaptcha.com' );
				$out[] = array( $dir, 'https://*.hcaptcha.com' );
			}
			return $out;
		}
		return array();
	}

	/**
	 * Map tile addresses in a script's text, such as https://tile.openstreetmap.org/{z}/{x}/{y}.png (also written with
	 * \/ as JSON does). A {s} in the name stands for any of the server's letters.
	 *
	 * @param string $text The script's text.
	 * @return string[] Origins (with *. for {s}).
	 */
	public static function tile_templates( $text ) {
		$out = array();
		if ( false === strpos( (string) $text, '{z}' ) ) {
			return $out;
		}
		if ( preg_match_all( '#(?:https?:)?//[^\s"\'<>]*\{z\}#i', str_replace( '\\/', '/', (string) $text ), $m ) ) {
			foreach ( $m[0] as $u ) {
				if ( preg_match( '#^((?:https?:)?//)\{[a-z0-9-]+\}\.(.*)$#i', $u, $p ) ) {
					$o = self::origin_of( $p[1] . 'tile-letter.' . $p[2] );
					$o = '' !== $o ? str_replace( '://tile-letter.', '://*.', $o ) : '';
				} else {
					$o = self::origin_of( $u );
				}
				if ( '' !== $o && ! in_array( $o, $out, true ) ) {
					$out[] = $o;
				}
			}
		}
		return $out;
	}

	/** @return string[] The addresses of a srcset. */
	private static function srcset( $srcset ) {
		$out = array();
		foreach ( explode( ',', (string) $srcset ) as $item ) {
			$u = strtok( trim( $item ), ' ' );
			if ( false !== $u && '' !== $u ) {
				$out[] = $u;
			}
		}
		return $out;
	}

	/**
	 * The origin of an address (scheme, host and a port that is not the scheme's own), for a policy and for the table.
	 *
	 * @param string $url  The address (relative ones are on the site).
	 * @param string $home The site's home address, for relative addresses.
	 * @return string scheme://host[:port], or data: and blob: for those, '' when it is none of these.
	 */
	public static function origin_of( $url, $home = '' ) {
		$url = trim( (string) $url );
		if ( '' === $url ) {
			return '';
		}
		if ( preg_match( '/^(data|blob):/i', $url, $m ) ) {
			return strtolower( $m[1] ) . ':';
		}
		if ( 0 === strpos( $url, '//' ) ) {
			$url = 'https:' . $url;
		} elseif ( ! preg_match( '#^[a-z][a-z0-9+.-]*://#i', $url ) ) {
			return '' !== $home && ! preg_match( '/^[a-z][a-z0-9+.-]*:/i', $url ) ? self::origin_of( $home ) : '';
		}
		$p = wp_parse_url( $url );
		if ( ! is_array( $p ) || empty( $p['scheme'] ) || empty( $p['host'] ) ) {
			return '';
		}
		$scheme = strtolower( $p['scheme'] );
		$host   = strtolower( $p['host'] );
		if ( ! in_array( $scheme, array( 'http', 'https', 'ws', 'wss' ), true ) || ! preg_match( '/^(\[[0-9a-f:.]+\]|[a-z0-9.-]+)$/', $host ) ) {
			return '';
		}
		$port = isset( $p['port'] ) ? (int) $p['port'] : 0;
		$own  = array( 'http' => 80, 'https' => 443, 'ws' => 80, 'wss' => 443 );
		return substr( $scheme . '://' . $host . ( $port && $port !== $own[ $scheme ] ? ':' . $port : '' ), 0, 160 );
	}

	/**
	 * Fetch the site's own pages and build the starting policy: the home page, the five newest pages and the newest
	 * item of each other public kind (a post, a listing, a guide), at most 12 in all.
	 *
	 * @return array policy (string), pages (int, how many were read).
	 */
	public static function build_from_site() {
		$urls  = array( home_url( '/' ) );
		$types = array_values( array_diff( get_post_types( array( 'public' => true ) ), array( 'attachment', 'page' ) ) );
		foreach ( array_merge( array( 'page' ), $types ) as $type ) {
			$ids = get_posts( array( 'post_type' => $type, 'post_status' => 'publish', 'numberposts' => 'page' === $type ? 5 : 1, 'fields' => 'ids', 'has_password' => false ) );
			foreach ( $ids as $id ) {
				$urls[] = (string) get_permalink( (int) $id );
			}
		}
		$pages = array();
		foreach ( array_slice( array_unique( array_filter( $urls ) ), 0, 12 ) as $u ) {
			$res = wp_remote_get( $u, array( 'timeout' => 10, 'redirection' => 2, 'limit_response_size' => 2 * MB_IN_BYTES ) );
			if ( ! is_wp_error( $res ) && 200 === (int) wp_remote_retrieve_response_code( $res ) ) {
				$pages[] = (string) wp_remote_retrieve_body( $res );
			}
		}
		return array( 'policy' => self::build_policy( $pages, home_url( '/' ) ), 'pages' => count( $pages ) );
	}

	/* ------------------------------------------------------------------ the route */

	public static function routes() {
		register_rest_route(
			self::NS,
			self::ROUTE,
			array(
				'methods'             => 'POST',
				'callback'            => array( __CLASS__, 'take' ),
				'permission_callback' => '__return_true', // Browsers send reports without signing in: what is taken is checked below.
			)
		);
	}

	/**
	 * Take one report (application/csp-report) or a batch (application/reports+json).
	 *
	 * @param WP_REST_Request $request The request.
	 * @return WP_REST_Response|WP_Error
	 */
	public static function take( $request ) {
		$body = (string) $request->get_body();
		$len  = (int) $request->get_header( 'content_length' );
		if ( strlen( $body ) > self::MAX_BODY || $len > self::MAX_BODY ) {
			return new WP_Error( 'drxh_csp_size', 'Too large.', array( 'status' => 413 ) );
		}
		$type = strtolower( trim( (string) strtok( (string) $request->get_header( 'content_type' ), ';' ) ) );
		if ( ! in_array( $type, array( 'application/csp-report', 'application/reports+json', 'application/json' ), true ) ) {
			return new WP_Error( 'drxh_csp_type', 'Not a report.', array( 'status' => 415 ) );
		}
		if ( ! self::rate_ok() ) {
			return new WP_Error( 'drxh_csp_rate', 'Too many reports.', array( 'status' => 429 ) );
		}
		$reports = self::parse( $body, (string) $request->get_header( 'user_agent' ) );
		if ( ! $reports ) {
			return new WP_Error( 'drxh_csp_shape', 'Not a report.', array( 'status' => 400 ) );
		}
		self::count_all( $reports );
		return new WP_REST_Response( null, 204 );
	}

	/**
	 * The reports in a body, as kept: directive, origin, path, family. Anything else is dropped here.
	 *
	 * @param string $body The request body.
	 * @param string $ua   The request's user agent (only its browser family is used).
	 * @return array[]
	 */
	public static function parse( $body, $ua = '' ) {
		$data = json_decode( (string) $body, true );
		if ( ! is_array( $data ) ) {
			return array();
		}
		$items = array();
		if ( isset( $data['csp-report'] ) && is_array( $data['csp-report'] ) ) {
			$r       = $data['csp-report'];
			$items[] = array(
				'doc'       => isset( $r['document-uri'] ) ? $r['document-uri'] : '',
				'blocked'   => isset( $r['blocked-uri'] ) ? $r['blocked-uri'] : '',
				'directive' => isset( $r['effective-directive'] ) ? $r['effective-directive'] : ( isset( $r['violated-directive'] ) ? $r['violated-directive'] : '' ),
				'ua'        => $ua,
			);
		} elseif ( array_keys( $data ) === range( 0, count( $data ) - 1 ) ) {
			foreach ( array_slice( $data, 0, self::BATCH_MAX ) as $one ) {
				if ( ! is_array( $one ) || ! isset( $one['type'], $one['body'] ) || 'csp-violation' !== $one['type'] || ! is_array( $one['body'] ) ) {
					continue;
				}
				$b       = $one['body'];
				$items[] = array(
					'doc'       => isset( $b['documentURL'] ) ? $b['documentURL'] : ( isset( $one['url'] ) ? $one['url'] : '' ),
					'blocked'   => isset( $b['blockedURL'] ) ? $b['blockedURL'] : '',
					'directive' => isset( $b['effectiveDirective'] ) ? $b['effectiveDirective'] : '',
					'ua'        => isset( $one['user_agent'] ) && is_string( $one['user_agent'] ) ? $one['user_agent'] : $ua,
				);
			}
		}
		$out = array();
		foreach ( $items as $it ) {
			if ( ! is_string( $it['doc'] ) || ! is_string( $it['blocked'] ) || ! is_string( $it['directive'] ) ) {
				continue;
			}
			$dir = strtolower( (string) strtok( trim( $it['directive'] ), ' ' ) );
			if ( ! in_array( $dir, self::DIRECTIVES, true ) ) {
				continue;
			}
			$path = self::page_path( $it['doc'] );
			if ( null === $path ) {
				continue; // A page of another site.
			}
			$blocked = strtolower( trim( $it['blocked'] ) );
			$origin  = in_array( $blocked, self::WORDS, true ) ? $blocked : self::origin_of( $it['blocked'] );
			if ( '' === $origin ) {
				continue;
			}
			$out[] = array( 'directive' => $dir, 'origin' => $origin, 'path' => $path, 'family' => self::family( (string) $it['ua'] ) );
		}
		return $out;
	}

	/**
	 * The path of one of this site's pages, without its query and fragment.
	 *
	 * @param string $url The page's full address.
	 * @return string|null null when the page is not on this site.
	 */
	public static function page_path( $url ) {
		$p    = wp_parse_url( (string) $url );
		$home = wp_parse_url( home_url( '/' ) );
		if ( ! is_array( $p ) || empty( $p['host'] ) || ! is_array( $home ) || strtolower( (string) $p['host'] ) !== strtolower( (string) $home['host'] ) ) {
			return null;
		}
		$path = isset( $p['path'] ) && '' !== $p['path'] ? $p['path'] : '/';
		$path = (string) preg_replace( '/[^A-Za-z0-9._~!$&()*+=:@%\/-]/', '', $path );
		return substr( '' === $path ? '/' : $path, 0, 160 );
	}

	/** @return string A short browser family: Edge, Chrome, Firefox, Safari or Other. */
	public static function family( $ua ) {
		$ua = (string) $ua;
		if ( false !== strpos( $ua, 'Edg/' ) ) {
			return 'Edge';
		}
		if ( false !== strpos( $ua, 'Firefox/' ) ) {
			return 'Firefox';
		}
		if ( false !== strpos( $ua, 'Chrome/' ) || false !== strpos( $ua, 'Chromium/' ) ) {
			return 'Chrome';
		}
		if ( false !== strpos( $ua, 'Safari/' ) ) {
			return 'Safari';
		}
		return 'Other';
	}

	/** @return bool Whether this address may send one more report now (the shared visitor address rule, IPv6 by /64). */
	public static function rate_ok() {
		$ip = DoctorX_Hardening_Guard::ip();
		// Only a keyed hash of the address, for one minute: the address itself is not kept.
		$key = 'doctorx_hardening_csp_rl_' . substr( wp_hash( DoctorX_Hardening_Guard::key( '' !== $ip ? $ip : 'none' ), 'nonce' ), 0, 20 );
		$n   = (int) get_transient( $key );
		if ( $n >= self::RATE_MAX ) {
			return false;
		}
		set_transient( $key, $n + 1, self::RATE_WINDOW );
		return true;
	}

	/**
	 * Count the reports of one request. Reports that arrive at the same moment take turns: a short lock (a setting that
	 * only one request can add, see lock()), so no count is lost when two requests change the same day at once.
	 *
	 * @param array[] $reports Parsed reports.
	 */
	private static function count_all( array $reports ) {
		if ( ! self::lock() ) {
			return; // The lock stayed busy for about three seconds: these reports are not counted.
		}
		$day = gmdate( 'Ymd' );
		wp_cache_delete( self::DAY . $day, 'options' ); // Read what the request before this one wrote, not an older copy.
		wp_cache_delete( self::DAYS, 'options' );
		$rows = self::day_rows( $day );
		$keys = array();
		foreach ( $rows as $i => $row ) {
			$keys[ isset( $row['k'] ) ? (string) $row['k'] : '' ] = $i;
		}
		$changed = false;
		foreach ( $reports as $r ) {
			$key = md5( $r['directive'] . "\n" . $r['origin'] . "\n" . $r['path'] . "\n" . $r['family'] );
			if ( isset( $keys[ $key ] ) ) {
				$rows[ $keys[ $key ] ]['hits'] = (int) $rows[ $keys[ $key ] ]['hits'] + 1;
			} elseif ( count( $rows ) < self::DAY_ROWS ) {
				$keys[ $key ] = count( $rows );
				$rows[]       = array( 'k' => $key, 'directive' => $r['directive'], 'origin' => $r['origin'], 'path' => $r['path'], 'family' => $r['family'], 'hits' => 1 );
			} else {
				continue; // The day is full: only rows already there count up.
			}
			$changed = true;
		}
		if ( $changed ) {
			update_option( self::DAY . $day, $rows, false );
			$days = self::days();
			if ( ! in_array( $day, $days, true ) ) {
				$days[] = $day;
				update_option( self::DAYS, $days, false );
			}
		}
		self::unlock();
	}

	/**
	 * Take the counting lock. add_option() adds a setting only when no request has added it yet (the database refuses
	 * a second row of the same name and value), so only one request at a time holds it. A lock left by a request that
	 * stopped half way is taken over after 10 seconds.
	 *
	 * @return bool Taken.
	 */
	private static function lock() {
		for ( $try = 0; $try < 150; $try++ ) {
			wp_cache_delete( self::LOCK, 'options' ); // Ask the database each time, not a copy kept by this request.
			if ( add_option( self::LOCK, '1', '', false ) ) {
				update_option( self::LOCK . '_at', (string) microtime( true ), false );
				return true;
			}
			// After a second of waiting, and again every 10 tries: a request that waits while the lock gets old takes it over too.
			if ( $try >= 50 && 0 === $try % 10 ) {
				wp_cache_delete( self::LOCK . '_at', 'options' );
				if ( microtime( true ) - (float) get_option( self::LOCK . '_at', 0 ) > 10 ) {
					update_option( self::LOCK . '_at', (string) microtime( true ), false ); // The others waiting see it taken over and leave the next lock alone.
					delete_option( self::LOCK ); // Left behind by a request that did not finish.
				}
			}
			usleep( 20000 );
		}
		return false;
	}

	private static function unlock() {
		delete_option( self::LOCK );
	}

	/** Daily: days older than 30 go. */
	public static function purge() {
		$days = self::days();
		if ( ! $days ) {
			return;
		}
		$oldest = gmdate( 'Ymd', time() - self::KEEP_DAYS * DAY_IN_SECONDS );
		$keep   = array();
		foreach ( $days as $day ) {
			if ( $day < $oldest ) {
				delete_option( self::DAY . $day );
			} else {
				$keep[] = $day;
			}
		}
		if ( $keep ) {
			update_option( self::DAYS, $keep, false );
		} else {
			delete_option( self::DAYS );
		}
	}

	/* ------------------------------------------------------------------ what was gathered */

	/**
	 * Reports of the last 30 days, grouped by directive and origin, the most reported first.
	 *
	 * @return array[] directive, origin, hits, pages, last (Y-m-d), families, top (the path with most reports), suggestion.
	 */
	public static function summary() {
		$oldest = gmdate( 'Ymd', time() - self::KEEP_DAYS * DAY_IN_SECONDS );
		$groups = array();
		foreach ( self::days() as $day ) {
			if ( $day < $oldest ) {
				continue;
			}
			foreach ( self::day_rows( $day ) as $row ) {
				if ( ! isset( $row['directive'], $row['origin'], $row['path'], $row['family'], $row['hits'] ) ) {
					continue;
				}
				$g = (string) $row['directive'] . "\n" . (string) $row['origin'];
				if ( ! isset( $groups[ $g ] ) ) {
					$groups[ $g ] = array( 'directive' => (string) $row['directive'], 'origin' => (string) $row['origin'], 'hits' => 0, 'paths' => array(), 'last' => '', 'families' => array() );
				}
				$groups[ $g ]['hits'] += (int) $row['hits'];
				$path = (string) $row['path'];
				$groups[ $g ]['paths'][ $path ] = ( isset( $groups[ $g ]['paths'][ $path ] ) ? $groups[ $g ]['paths'][ $path ] : 0 ) + (int) $row['hits'];
				$groups[ $g ]['families'][ (string) $row['family'] ] = 1;
				$groups[ $g ]['last'] = max( $groups[ $g ]['last'], $day );
			}
		}
		$out = array();
		foreach ( $groups as $g ) {
			$paths = $g['paths'];
			uksort( $paths, static function ( $a, $b ) use ( $paths ) {
				return $paths[ $b ] <=> $paths[ $a ] ?: strcmp( $a, $b );
			} );
			$fam = array_keys( $g['families'] );
			sort( $fam );
			$out[] = array(
				'directive'  => $g['directive'],
				'origin'     => $g['origin'],
				'hits'       => $g['hits'],
				'pages'      => count( $paths ),
				'last'       => substr( $g['last'], 0, 4 ) . '-' . substr( $g['last'], 4, 2 ) . '-' . substr( $g['last'], 6, 2 ),
				'families'   => implode( ', ', $fam ),
				'top'        => (string) key( $paths ),
				'suggestion' => self::suggest( $g['directive'], $g['origin'] ),
			);
		}
		usort( $out, static function ( $a, $b ) {
			return $b['hits'] <=> $a['hits'] ?: strcmp( $a['directive'] . $a['origin'], $b['directive'] . $b['origin'] );
		} );
		return array_slice( $out, 0, 200 );
	}

	/**
	 * A plain suggestion for one directive and origin.
	 *
	 * @param string $directive The directive.
	 * @param string $origin    An origin, or a word such as inline.
	 * @return string
	 */
	public static function suggest( $directive, $origin ) {
		$dir = in_array( $directive, array( 'script-src-elem', 'script-src-attr' ), true ) ? 'script-src' : ( in_array( $directive, array( 'style-src-elem', 'style-src-attr' ), true ) ? 'style-src' : $directive );
		switch ( $origin ) {
			case 'inline':
				/* translators: %s: directive name */
				return sprintf( __( "Code written into the page itself: add 'unsafe-inline' to %s, or move that code into a file.", 'doctorx-hardening' ), $dir );
			case 'eval':
				/* translators: %s: directive name */
				return sprintf( __( "Code that builds code as it runs: add 'unsafe-eval' to %s if you trust the script that does it.", 'doctorx-hardening' ), $dir );
			case 'wasm-eval':
				/* translators: %s: directive name */
				return sprintf( __( "WebAssembly: add 'wasm-unsafe-eval' to %s.", 'doctorx-hardening' ), $dir );
			case 'data':
			case 'blob':
				/* translators: 1: a source such as data: or an origin such as https://example.com, 2: directive name */
				return sprintf( __( 'Add %1$s to %2$s.', 'doctorx-hardening' ), $origin . ':', $dir );
			case 'self':
				/* translators: %s: directive name */
				return sprintf( __( "Add 'self' to %s.", 'doctorx-hardening' ), $dir );
			case 'trusted-types-policy':
			case 'trusted-types-sink':
				return __( 'Trusted Types: nothing to add here.', 'doctorx-hardening' );
		}
		$o = self::origin_of( $origin );
		if ( '' === $o ) {
			return '';
		}
		/* translators: 1: a source such as data: or an origin such as https://example.com, 2: directive name */
		return sprintf( __( 'Add %1$s to %2$s.', 'doctorx-hardening' ), $o === self::origin_of( home_url( '/' ) ) ? "'self'" : $o, $dir );
	}

	/* ------------------------------------------------------------------ privacy */

	public static function exporters( $exporters ) {
		$exporters['doctorx-hardening-csp'] = array(
			'exporter_friendly_name' => __( 'Content policy reports (DoctorX Hardening)', 'doctorx-hardening' ),
			'callback'               => array( __CLASS__, 'export' ),
		);
		return $exporters;
	}

	/** Nothing in the reports belongs to a person: no address, no account, no full user agent. */
	public static function export( $email, $page = 1 ) {
		return array( 'data' => array(), 'done' => true );
	}

	public static function policy_text() {
		if ( function_exists( 'wp_add_privacy_policy_content' ) ) {
			wp_add_privacy_policy_content( 'DoctorX Hardening', wp_kses_post( '<p>' . __( 'When a browser reports that a page of this site loaded something its content policy does not list, the site keeps the day, the kind of thing, the website it came from, the path of the page (without anything after a question mark), the browser family (such as Chrome or Firefox) and a count, for 30 days. It does not keep your IP address, your full browser details or anything that names you.', 'doctorx-hardening' ) . '</p>' ) );
		}
	}
}
