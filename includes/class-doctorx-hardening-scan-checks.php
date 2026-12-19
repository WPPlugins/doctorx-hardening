<?php
/**
 * The scan's checks (see DoctorX_Hardening_Scan). Each check works until the step's time is up and keeps where it got
 * to in the scan's state, so the next step goes on from there.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Scan_Checks {

	/** Files larger than this are not read (see the filter doctorx_hardening_scan_max_bytes). */
	const MAX_BYTES = 3145728;

	/** A walk remembers at most this many folders it went through by way of a link (and as many more walked for the files left out of the scan only); past that it follows no new link of that kind (see follow()). */
	const MAX_SEEN = 2000;

	/** The checks that go through the files, by what is left out of the scan and whether the other folders are read (Settings). */
	const WALKS = array( 'core', 'core_unknown', 'plugins', 'themes', 'malware', 'public' );

	/**
	 * A check => the checks after it that it leaves some of its work to when they are in the scan: the unknown-files
	 * check leaves the folders the malware check reads to it (see core_unknown()).
	 */
	const LEAVES_TO = array( 'core_unknown' => array( 'malware' ) );

	/** Unknown files named through one link among WordPress's own files, and PHP files named in one part of the uploads folder; the others there are counted in one issue (see via_more() and up_more()). */
	const VIA_NAMED = 20;

	/** Links not followed because the walk reaches their folder on its own, kept in case that walk has to leave it out (see follow()). */
	const MAX_LATER = 200;

	/** Files named one by one in all, through links among WordPress's own files or in the uploads folder; the others are counted (see named()). */
	const MAX_NAMED = 100;

	/** Links of one kind named one by one in a check (leading up out of the site, into a folder read in its own place, or not followed as the walk's memory is full); the others are counted in its note (see link_named()). */
	const MAX_LINKS = 20;

	/** @var array The settings files read for translation files in this scan step (see near_read()). */
	private static $near = array();

	/** @var array|null The ignored issues, read once in a scan step when first needed (see up_named() and link_named()). */
	private static $ign = null;

	/** Closed plugins asked about at WordPress.org in one scan, at most. */
	const MAX_ASKS = 10;

	/** @var array|null The signatures, read once per request. */
	private static $sigs = null;

	/**
	 * The checks, in the order they run.
	 *
	 * @return string[] id => name.
	 */
	public static function labels() {
		return array(
			'firewall'     => __( 'Firewall status', 'doctorx-hardening' ),
			'disk'         => __( 'Disk space', 'doctorx-hardening' ),
			'address'      => __( 'How the visitor\'s address is read', 'doctorx-hardening' ),
			'options'      => __( 'Suspicious settings', 'doctorx-hardening' ),
			'admins'       => __( 'Suspicious administrators', 'doctorx-hardening' ),
			'versions'     => __( 'Old versions and closed plugins', 'doctorx-hardening' ),
			'passwords'    => __( 'Weak administrator passwords', 'doctorx-hardening' ),
			'core'         => __( 'WordPress files changed or missing', 'doctorx-hardening' ),
			'core_unknown' => __( 'Unknown files among WordPress\'s own', 'doctorx-hardening' ),
			'plugins'      => __( 'Plugin files against WordPress.org', 'doctorx-hardening' ),
			'themes'       => __( 'Theme files', 'doctorx-hardening' ),
			'malware'      => __( 'Malware signatures and suspicious file contents', 'doctorx-hardening' ),
			'posts'        => __( 'Posts and pages', 'doctorx-hardening' ),
			'comments'     => __( 'Comments', 'doctorx-hardening' ),
			'gsb'          => __( 'Google Safe Browsing (with your own key)', 'doctorx-hardening' ),
			'fpd'          => __( 'Full path disclosure', 'doctorx-hardening' ),
			'listing'      => __( 'Directory listing', 'doctorx-hardening' ),
			'public'       => __( 'Files that should not be public', 'doctorx-hardening' ),
		);
	}

	/**
	 * Run a check until it is done or the step's time is up.
	 *
	 * @param string $check The check's id.
	 * @param array  $st    The scan's state.
	 * @param float  $until Stop by this moment (microtime( true )).
	 * @return bool The check is done.
	 */
	public static function run( $check, array &$st, $until ) {
		if ( ! isset( $st['cur'] ) || ! is_array( $st['cur'] ) ) {
			$st['cur'] = array();
		}
		switch ( $check ) {
			case 'firewall':
				return self::firewall( $st );
			case 'disk':
				return self::disk( $st );
			case 'address':
				return self::address( $st );
			case 'options':
				return self::options( $st );
			case 'admins':
				return self::admins_check( $st );
			case 'versions':
				return self::versions( $st, $until );
			case 'passwords':
				return self::passwords( $st, $until );
			case 'core':
				return self::core( $st, $until );
			case 'core_unknown':
				return self::core_unknown( $st, $until );
			case 'plugins':
				return self::packages( $st, $until, 'plugin' );
			case 'themes':
				return self::packages( $st, $until, 'theme' );
			case 'malware':
				return self::malware( $st, $until );
			case 'posts':
				return self::posts( $st, $until );
			case 'comments':
				return self::comments( $st, $until );
			case 'gsb':
				return self::gsb( $st );
			case 'fpd':
				return self::fpd( $st );
			case 'listing':
				return self::listing( $st );
			case 'public':
				return self::public_files( $st );
		}
		return true;
	}

	/* ------------------------------------------------------------------ small helpers */

	/**
	 * Add an issue (see DoctorX_Hardening_Scan::add()).
	 *
	 * @param array  $st     The state.
	 * @param string $check  The check.
	 * @param string $level  The level.
	 * @param string $where  Where.
	 * @param string $what   What.
	 * @param string $fix    How to fix it.
	 * @param string $sig    What it is now.
	 * @param string $repair '' or 'core'.
	 * @param string $kind   Tells two issues about one item apart.
	 */
	private static function add( array &$st, $check, $level, $where, $what, $fix, $sig = '', $repair = '', $kind = '' ) {
		DoctorX_Hardening_Scan::add( $st, $check, $level, $where, $what, $fix, $sig, $repair, $kind );
	}

	/**
	 * Say how a check went.
	 *
	 * @param array  $st    The state.
	 * @param string $check The check.
	 * @param string $state 'checked' or 'not'.
	 * @param string $text  Plain words.
	 */
	private static function note( array &$st, $check, $state, $text ) {
		DoctorX_Hardening_Scan::note( $st, $check, $state, $text );
	}

	/** @return string The site's main folder, with a slash. */
	private static function root() {
		return wp_normalize_path( DoctorX_Hardening_Core_Sums::root() );
	}

	/**
	 * A path as the screen shows it: from the site's main folder.
	 *
	 * @param string $path The full path.
	 * @return string
	 */
	public static function rel( $path ) {
		$path = wp_normalize_path( (string) $path );
		$root = self::root();
		return 0 === strpos( $path, $root ) ? substr( $path, strlen( $root ) ) : $path;
	}

	/**
	 * Is a file one the owner left out of the scan (Settings: paths to leave out, * for any text)?
	 *
	 * @param string $rel Path from the main folder (a full path for a file outside it).
	 * @return bool
	 */
	private static function excluded( $rel ) {
		foreach ( self::leave_pats() as $forms ) {
			foreach ( $forms as $p ) {
				if ( fnmatch( $p, $rel ) || 0 === strpos( $rel, rtrim( $p, '/' ) . '/' ) ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * The paths left out of the scan (Settings), each in the forms it is matched in: from the main folder, as most
	 * are written (a / at the start is dropped, unless what it begins with is not in the main folder); and, for a
	 * full path (also one with a drive letter), that path from the main folder when it is in it, or the full path as
	 * it is, as files outside the main folder (such as a wp-content kept elsewhere) are named by their full path.
	 *
	 * @return array<int,array<int,string>>
	 */
	private static function leave_pats() {
		static $pats = array();
		$text = DoctorX_Hardening_Scan::settings()['leave_out'];
		$root = self::root();
		$key  = $root . "\n" . $text;
		if ( isset( $pats[ $key ] ) ) {
			return $pats[ $key ];
		}
		$out = array();
		foreach ( preg_split( '/[\r\n]+/', $text ) as $line ) {
			$p     = wp_normalize_path( trim( $line ) );
			$forms = array( ltrim( $p, '/' ) );
			if ( '' === $forms[0] ) {
				continue;
			}
			// A full path (also with a drive letter, as on Windows): its first folder has a name, not a pattern (such
			// as /*.log, matched as *.log).
			if ( 1 === preg_match( '#\A(?:[A-Za-z]:)?/[^/*?\[]++/#', $p . '/' ) ) {
				$forms[] = 0 === strpos( $p, $root ) ? substr( $p, strlen( $root ) ) : $p;
				if ( '/' === $p[0] && ! file_exists( $root . explode( '/', $forms[0] )[0] ) ) {
					// Its first part is not in the main folder (as wp-content is, for /wp-content/cache): it is not a
					// path from the main folder written with a / at the start.
					unset( $forms[0] );
				}
			}
			$out[] = array_values( array_unique( array_filter( $forms ) ) );
		}
		$pats = array( $key => $out );
		return $out;
	}

	/**
	 * Does a file name end like a PHP file?
	 *
	 * @param string $name The name.
	 * @return bool
	 */
	public static function is_php( $name ) {
		return (bool) preg_match( '/\.(?:php[0-9]?|phtml|pht|phar|phps|inc)$/i', (string) $name );
	}

	/** @return int Files larger than this are not read. */
	private static function max_bytes() {
		/**
		 * Files larger than this many bytes are not read by the malware check (they are counted as skipped).
		 *
		 * @param int $bytes 3 MB.
		 */
		return max( 65536, (int) apply_filters( 'doctorx_hardening_scan_max_bytes', self::MAX_BYTES ) );
	}

	/**
	 * A request from the site to itself or to WordPress.org (never while a visitor waits: the scan runs by cron).
	 *
	 * @param string $url  The address.
	 * @param array  $args More arguments.
	 * @return array|WP_Error
	 */
	private static function get( $url, $args = array() ) {
		return wp_remote_get(
			$url,
			array_merge(
				array(
					'timeout'             => 10,
					'redirection'         => 0,
					'limit_response_size' => 65536,
					'sslverify'           => false === strpos( $url, '.wordpress.org/' ) && false === strpos( $url, 'googleapis.com/' ) ? false : true,
				),
				$args
			)
		);
	}

	/** @return array[] The signatures (see includes/scan-signatures.php). */
	public static function signatures() {
		if ( null !== self::$sigs ) {
			return self::$sigs;
		}
		$list = include __DIR__ . '/scan-signatures.php';
		/**
		 * The signatures the malware check looks for. Each: id, level (critical, high, medium, low), in ('php', 'any'
		 * or 'config'), re (a regular expression), what (plain words), and join (optional: true reads the file with each
		 * joint of two quoted pieces turned into the character \x01, see includes/scan-signatures.php).
		 *
		 * @param array[] $list The shipped list.
		 */
		$list = apply_filters( 'doctorx_hardening_scan_signatures', is_array( $list ) ? $list : array() );
		$out  = array();
		foreach ( (array) $list as $sig ) {
			if ( is_array( $sig ) && isset( $sig['re'], $sig['id'] ) && '' !== (string) $sig['re'] ) {
				$out[] = array(
					'id'    => (string) $sig['id'],
					'level' => isset( $sig['level'] ) && isset( DoctorX_Hardening_Scan::LEVELS[ $sig['level'] ] ) ? (string) $sig['level'] : 'high',
					'in'    => isset( $sig['in'] ) && in_array( $sig['in'], array( 'php', 'any', 'config' ), true ) ? $sig['in'] : 'php',
					're'    => (string) $sig['re'],
					'what'  => isset( $sig['what'] ) ? (string) $sig['what'] : (string) $sig['id'],
					'join'  => ! empty( $sig['join'] ),
				);
			}
		}
		self::$sigs = $out;
		return $out;
	}

	/**
	 * The first signature a text matches.
	 *
	 * @param string   $text The text.
	 * @param string   $kind 'php', 'other' (any but PHP) or 'config'.
	 * @param string[] $skip Signature ids to leave out.
	 * @return array|null The signature.
	 */
	public static function match( $text, $kind, array $skip = array() ) {
		$best   = null;
		$joined = null;
		foreach ( self::signatures() as $sig ) {
			$fits = 'config' === $kind ? 'config' === $sig['in'] : ( 'any' === $sig['in'] || ( 'php' === $kind && 'php' === $sig['in'] ) );
			if ( ! $fits || in_array( $sig['id'], $skip, true ) || ( null !== $best && DoctorX_Hardening_Scan::LEVELS[ $sig['level'] ] <= DoctorX_Hardening_Scan::LEVELS[ $best['level'] ] ) ) {
				continue;
			}
			if ( $sig['join'] && null === $joined ) {
				$joined = (string) preg_replace( '/([\'"])\s*\.\s*([\'"])/', "\x01", $text );
			}
			if ( 1 === preg_match( $sig['re'], $sig['join'] ? $joined : $text ) ) {
				$best = $sig;
			}
		}
		return $best;
	}

	/** @return string[] Places known for malware (host names; a name covers its subdomains). */
	public static function bad_hosts() {
		static $hosts = null;
		if ( null === $hosts ) {
			$list = array(
				'lowerbeforwarden.ml',
				'letsmakeparty3.ga',
				'js.donatelloflowfirstly.ga',
				'track.violetlovelines.com',
				'trend.stablelightway.com',
				'js.digestcolect.com',
				'collect.installeranalytics.com',
				'dns.createrelativelinks.com',
			);
			/**
			 * Places known for malware: a link or script in the content, the settings or a file that names one is an
			 * issue. A host name covers its subdomains.
			 *
			 * @param string[] $list The shipped list.
			 */
			$list  = (array) apply_filters( 'doctorx_hardening_scan_bad_hosts', $list );
			$hosts = array_values( array_filter( array_map( 'strtolower', array_map( 'trim', array_map( 'strval', $list ) ) ) ) );
		}
		return $hosts;
	}

	/**
	 * Every host a text links to or loads from.
	 *
	 * @param string $text The text.
	 * @return string[]
	 */
	public static function hosts_in( $text ) {
		if ( false === strpos( $text, '//' ) || ! preg_match_all( '#(?:https?:)?(?:\\\\/|/){2}([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)#i', $text, $m ) ) {
			return array();
		}
		return array_values( array_unique( array_map( 'strtolower', $m[1] ) ) );
	}

	/**
	 * Is a host on the list of places known for malware?
	 *
	 * @param string $host The host.
	 * @return string The listed name, or ''.
	 */
	public static function bad_host( $host ) {
		$host = strtolower( rtrim( (string) $host, '.' ) );
		foreach ( self::bad_hosts() as $bad ) {
			if ( $host === $bad || substr( $host, -strlen( '.' . $bad ) ) === '.' . $bad ) {
				return $bad;
			}
		}
		return '';
	}

	/** @return string[] This site's own host names. */
	private static function own_hosts() {
		$own = array();
		foreach ( array( home_url( '/' ), site_url( '/' ) ) as $u ) {
			$h = strtolower( (string) wp_parse_url( $u, PHP_URL_HOST ) );
			if ( '' !== $h ) {
				$own[] = $h;
				$own[] = 0 === strpos( $h, 'www.' ) ? substr( $h, 4 ) : 'www.' . $h;
			}
		}
		return array_values( array_unique( $own ) );
	}

	/**
	 * What is wrong with some HTML (a post, a comment, a setting): links or scripts to places known for malware,
	 * hidden frames, scripts from other sites, scripts that decode code.
	 *
	 * @param string $html   The HTML.
	 * @param bool   $strict Scripts from other sites count too (posts; settings and comments only count bad places).
	 * @return array[] Each: { level, what, kind }.
	 */
	public static function html_problems( $html, $strict = true ) {
		$out = array();
		foreach ( self::hosts_in( $html ) as $host ) {
			$bad = self::bad_host( $host );
			if ( '' !== $bad ) {
				$out[] = array(
					'level' => 'high',
					/* translators: %s: host name */
					'what'  => sprintf( __( 'It links to or loads from %s, a place known for malware.', 'doctorx-hardening' ), $host ),
					'kind'  => 'bad:' . $host,
				);
			}
		}
		// The tag name is written in two parts here and below ('<scr' . 'ipt', [i]), so the plugin's own code holds no script tag.
		if ( false === stripos( $html, '<iframe' ) && false === stripos( $html, '<scr' . 'ipt' ) && false === stripos( $html, 'eval' ) ) {
			return $out;
		}
		if ( preg_match_all( '/<iframe\b[^>]*>/i', $html, $m ) ) {
			foreach ( $m[0] as $tag ) {
				$hidden = preg_match( '/display\s*:\s*none|visibility\s*:\s*hidden/i', $tag )
					|| ( preg_match( '/\bwidth\s*=\s*["\']?\s*[01](?:px)?\s*["\'\s>\/]/i', $tag ) && preg_match( '/\bheight\s*=\s*["\']?\s*[01](?:px)?\s*["\'\s>\/]/i', $tag ) );
				if ( $hidden ) {
					$out[] = array(
						'level' => 'high',
						'what'  => __( 'A hidden frame loads another page.', 'doctorx-hardening' ),
						'kind'  => 'iframe',
					);
					break;
				}
			}
		}
		if ( preg_match_all( '/<scr[i]pt\b([^>]*)>(.*?)<\/script\s*>/is', $html, $m, PREG_SET_ORDER ) ) {
			$own = self::own_hosts();
			foreach ( $m as $one ) {
				if ( preg_match( '/\bsrc\s*=\s*["\']?\s*(?:https?:)?\/\/([^\/"\'\s>]+)/i', $one[1], $src ) ) {
					$host = strtolower( preg_replace( '/:\d+$/', '', $src[1] ) );
					if ( $strict && ! in_array( $host, $own, true ) && '' === self::bad_host( $host ) ) {
						$out[] = array(
							'level' => 'medium',
							/* translators: %s: host name */
							'what'  => sprintf( __( 'A script from %s is in the content.', 'doctorx-hardening' ), $host ),
							'kind'  => 'script:' . $host,
						);
					}
					continue;
				}
				$sig = self::match( (string) $one[2], 'other' );
				if ( $sig ) {
					$out[] = array(
						'level' => 'high',
						'what'  => __( 'A script in the content decodes and runs hidden code.', 'doctorx-hardening' ),
						'kind'  => 'script-code',
					);
				}
			}
		}
		$uniq = array();
		foreach ( $out as $o ) {
			$uniq[ $o['kind'] ] = $o;
		}
		return array_values( $uniq );
	}

	/** @return array id => WP_User: the administrators of this site (and the network's super admins). */
	public static function admins() {
		$out = array();
		foreach ( get_users( array( 'role' => 'administrator', 'number' => 500 ) ) as $u ) {
			$out[ (int) $u->ID ] = $u;
		}
		if ( is_multisite() ) {
			foreach ( get_super_admins() as $login ) {
				$u = get_user_by( 'login', $login );
				if ( $u ) {
					$out[ (int) $u->ID ] = $u;
				}
			}
		}
		ksort( $out );
		return $out;
	}

	/* ------------------------------------------------------------------ firewall, disk, address */

	/**
	 * Firewall status: what the filter doctorx_hardening_firewall_status says.
	 *
	 * @param array $st The state.
	 * @return bool
	 */
	private static function firewall( array &$st ) {
		/**
		 * The firewall's status for the scan. Answer true or 'on', 'learning', false or 'off', or an array
		 * { state: on|learning|off, text: plain words }. Nothing answers: the scan says "not checked".
		 *
		 * @param mixed $status null.
		 */
		$s = apply_filters( 'doctorx_hardening_firewall_status', null );
		if ( null === $s ) {
			self::note( $st, 'firewall', 'not', __( 'Not checked: the firewall did not answer.', 'doctorx-hardening' ) );
			return true;
		}
		$state = is_array( $s ) ? ( isset( $s['state'] ) ? (string) $s['state'] : '' ) : ( is_bool( $s ) ? ( $s ? 'on' : 'off' ) : (string) $s );
		$text  = is_array( $s ) && isset( $s['text'] ) ? (string) $s['text'] : '';
		if ( 'on' === $state ) {
			self::note( $st, 'firewall', 'checked', trim( __( 'The firewall is on.', 'doctorx-hardening' ) . ' ' . $text ) );
		} elseif ( 'learning' === $state ) {
			self::add( $st, 'firewall', 'medium', __( 'Firewall', 'doctorx-hardening' ), trim( __( 'The firewall is learning: it lets every request through.', 'doctorx-hardening' ) . ' ' . $text ), __( 'Switch the firewall to protect once it has learned the site.', 'doctorx-hardening' ), 'learning' );
			self::note( $st, 'firewall', 'checked', __( 'The firewall is learning.', 'doctorx-hardening' ) );
		} else {
			self::add( $st, 'firewall', 'high', __( 'Firewall', 'doctorx-hardening' ), trim( __( 'The firewall is off.', 'doctorx-hardening' ) . ' ' . $text ), __( 'Switch the firewall on in its settings.', 'doctorx-hardening' ), 'off' );
			self::note( $st, 'firewall', 'checked', __( 'The firewall is off.', 'doctorx-hardening' ) );
		}
		return true;
	}

	/**
	 * Disk space.
	 *
	 * @param array $st The state.
	 * @return bool
	 */
	private static function disk( array &$st ) {
		$free  = function_exists( 'disk_free_space' ) ? disk_free_space( self::root() ) : false;
		$total = function_exists( 'disk_total_space' ) ? disk_total_space( self::root() ) : false;
		/**
		 * Free disk space as the scan reads it (bytes), for a test or a host that reports it another way.
		 *
		 * @param float|false $free  Free bytes, or false when it cannot be read.
		 * @param float|false $total All bytes.
		 */
		$free = apply_filters( 'doctorx_hardening_scan_disk_free', $free, $total );
		/**
		 * All disk space as the scan reads it (bytes): a host with a quota per account can give the quota here.
		 *
		 * @param float|false $total All bytes, or false when it cannot be read.
		 * @param float|false $free  Free bytes.
		 */
		$total = apply_filters( 'doctorx_hardening_scan_disk_total', $total, $free );
		if ( ! is_numeric( $free ) || ! is_numeric( $total ) || $total <= 0 ) {
			self::note( $st, 'disk', 'not', __( 'Not checked: the server does not tell how much disk space is free.', 'doctorx-hardening' ) );
			return true;
		}
		$share = $free / $total;
		/* translators: 1: free space, 2: all space */
		$says  = sprintf( __( '%1$s free of %2$s.', 'doctorx-hardening' ), size_format( $free ), size_format( $total ) );
		$level = '';
		if ( $free < 100 * MB_IN_BYTES || $share < 0.01 ) {
			$level = 'critical';
		} elseif ( $free < GB_IN_BYTES && $share < 0.05 ) {
			$level = 'high';
		}
		if ( '' !== $level ) {
			self::add( $st, 'disk', $level, __( 'Disk', 'doctorx-hardening' ), __( 'Disk space is low.', 'doctorx-hardening' ) . ' ' . $says, __( 'Free some space (old backups, logs, unused copies) or ask your host for more. A full disk stops uploads, updates and backups, and can take the site down.', 'doctorx-hardening' ), $level );
		}
		self::note( $st, 'disk', 'checked', $says );
		return true;
	}

	/**
	 * How the visitor's address is read: a proxy in front of the site that is not named makes every visitor look
	 * like the proxy.
	 *
	 * @param array $st The state.
	 * @return bool
	 */
	private static function address( array &$st ) {
		$seen    = get_option( DoctorX_Hardening_Scan::SEEN, array() );
		$seen    = is_array( $seen ) ? $seen : array();
		$unnamed = DoctorX_Hardening_Probe_Ban::unnamed();
		$fix     = __( 'Settings → Hardening → Guard: under Behind a proxy choose the header your proxy sends and list its addresses. Behind Cloudflare, tick "Use the visitor\'s own address everywhere" and "Cloudflare\'s published addresses are my proxies too".', 'doctorx-hardening' );
		foreach ( array_keys( $unnamed ) as $ip ) {
			/* translators: %s: address */
			self::add( $st, 'address', 'high', (string) $ip, sprintf( __( 'Requests come through a proxy at %s that is not named here. Every visitor behind it is read as that one address, so the sign-in guard and the limits count them all as one.', 'doctorx-hardening' ), $ip ), $fix, 'unnamed' );
		}
		$remote = isset( $seen['remote'] ) ? (string) $seen['remote'] : '';
		if ( ! $unnamed && $remote && ! empty( $seen['heads'] ) && (string) $seen['ip'] === $remote && false === filter_var( $remote, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			/* translators: %s: address */
			self::add( $st, 'address', 'high', $remote, sprintf( __( 'Requests come through a proxy at the private address %s that is not named here. Every visitor is read as that address, and the guard never counts a private address, so it cannot pause anybody.', 'doctorx-hardening' ), $remote ), $fix, 'private' );
		}
		if ( ! $seen && ! $unnamed ) {
			self::note( $st, 'address', 'not', __( 'Not checked yet: how the address reads is learned when an administrator opens the Scan screen.', 'doctorx-hardening' ) );
		} elseif ( $seen && (string) $seen['ip'] !== $remote ) {
			self::note( $st, 'address', 'checked', __( 'The visitor\'s address is read from the header of a proxy named here.', 'doctorx-hardening' ) );
		} else {
			self::note( $st, 'address', 'checked', __( 'The visitor\'s address is read from the connection (REMOTE_ADDR).', 'doctorx-hardening' ) );
		}
		return true;
	}

	/* ------------------------------------------------------------------ settings */

	/**
	 * Suspicious settings: the site's address moved, active plugins that are gone, settings holding scripts or
	 * hidden code.
	 *
	 * @param array $st The state.
	 * @return bool
	 */
	private static function options( array &$st ) {
		$hosts = array();
		foreach ( array( 'home', 'siteurl' ) as $k ) {
			$hosts[ $k ] = strtolower( (string) wp_parse_url( (string) get_option( $k ), PHP_URL_HOST ) );
		}
		$bare = static function ( $h ) {
			return 0 === strpos( $h, 'www.' ) ? substr( $h, 4 ) : $h;
		};
		if ( $hosts['home'] && $hosts['siteurl'] && $bare( $hosts['home'] ) !== $bare( $hosts['siteurl'] ) ) {
			/* translators: 1: host, 2: host */
			self::add( $st, 'options', 'high', 'home, siteurl', sprintf( __( 'The Site Address (%1$s) and the WordPress Address (%2$s) name different domains.', 'doctorx-hardening' ), $hosts['home'], $hosts['siteurl'] ), __( 'If you did not set this, put both back under Settings → General. An attacker who changes them sends your visitors to another site.', 'doctorx-hardening' ), $hosts['home'] . '|' . $hosts['siteurl'] );
		}
		$last = DoctorX_Hardening_Scan::issues();
		$was  = isset( $last['hosts'] ) && is_array( $last['hosts'] ) ? $last['hosts'] : array();
		foreach ( $hosts as $k => $h ) {
			if ( isset( $was[ $k ] ) && '' !== (string) $was[ $k ] && (string) $was[ $k ] !== $h ) {
				/* translators: 1: setting, 2: old host, 3: new host */
				self::add( $st, 'options', 'critical', $k, sprintf( __( 'The site\'s address (%1$s) moved from %2$s to %3$s since the last scan.', 'doctorx-hardening' ), $k, $was[ $k ], $h ), __( 'If you did not move the site, put the address back under Settings → General (or in wp-config.php), then change every administrator\'s password.', 'doctorx-hardening' ), $h, '', 'moved' );
			}
		}
		$st['hosts']['own'] = $hosts;
		$active = (array) get_option( 'active_plugins', array() );
		if ( is_multisite() ) {
			$active = array_merge( $active, array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) );
		}
		foreach ( array_unique( array_map( 'strval', $active ) ) as $file ) {
			if ( '' !== $file && ( false !== strpos( $file, '..' ) || ! file_exists( WP_PLUGIN_DIR . '/' . $file ) ) ) {
				/* translators: %s: plugin file */
				self::add( $st, 'options', 'low', 'active_plugins', sprintf( __( 'An active plugin\'s file is missing: %s.', 'doctorx-hardening' ), $file ), __( 'Open the Plugins screen once: WordPress then switches the missing plugin off. If you did not remove it, find out who did.', 'doctorx-hardening' ), $file, '', $file );
			}
		}
		$n = 0;
		foreach ( wp_load_alloptions() as $name => $v ) {
			$name = (string) $name;
			if ( ! is_string( $v ) || strlen( $v ) < 24 || strlen( $v ) > 4 * MB_IN_BYTES || 0 === strpos( $name, '_transient' ) || 0 === strpos( $name, '_site_transient' ) || 0 === strpos( $name, 'doctorx_hardening_scan' ) ) {
				continue;
			}
			++$n;
			foreach ( self::html_problems( $v, false ) as $p ) {
				/* translators: %s: what was found */
				self::add( $st, 'options', $p['level'], $name, sprintf( __( 'The setting %1$s: %2$s', 'doctorx-hardening' ), $name, $p['what'] ), __( 'If you did not add this, find which plugin or theme owns the setting and clean it there, then change every administrator\'s password.', 'doctorx-hardening' ), md5( $v ), '', $p['kind'] );
			}
			if ( preg_match( '/[A-Za-z0-9+\/]{4000,}={0,2}/', $v, $m ) ) {
				$plain = base64_decode( substr( $m[0], 0, 400000 ), false ); // A long run in a setting: is code hidden in it?
				if ( is_string( $plain ) && preg_match( '/<\?php|\bev[a]l\s*\(|<scr[i]pt\b|\bb[a]se64_decode\s*\(|\bgz[i]nflate\s*\(/i', $plain ) ) {
					/* translators: %s: setting name */
					self::add( $st, 'options', 'medium', $name, sprintf( __( 'The setting %s holds a long encoded text that turns out to be code.', 'doctorx-hardening' ), $name ), __( 'Find which plugin or theme owns the setting. If none should hold code, clean it, then change every administrator\'s password.', 'doctorx-hardening' ), md5( $v ), '', 'base64' );
				}
			}
		}
		/* translators: %d: number of settings */
		self::note( $st, 'options', 'checked', sprintf( _n( '%d setting read, with the site\'s address and the active plugins.', '%d settings read, with the site\'s address and the active plugins.', $n, 'doctorx-hardening' ), $n ) );
		return true;
	}

	/* ------------------------------------------------------------------ administrators */

	/** @return string[] Patterns for the names attackers give the accounts they add. */
	public static function odd_name_patterns() {
		$list = array(
			'/^(?:wp|admin|support|system|root|user|wordpress)[-_.]?(?:[0-9a-f]{6,}|\d{4,})$/i',
			'/^(?:adm1n|wpadm1n|wp-?support|wordpress[-_.]?support|support[-_.]?wordpress|wp[-_.]?update|update[-_.]?wp|backup[-_.]?admin|admin[-_.]?backup|sysadmin[-_.]?wp)$/i',
			'/^[0-9a-f]{12,}$/i',
			'/^[a-z]{1,2}\d{6,}$/i',
		);
		/**
		 * Patterns for odd administrator names (regular expressions for the login name).
		 *
		 * @param string[] $list The shipped list.
		 */
		return array_values( array_filter( (array) apply_filters( 'doctorx_hardening_scan_odd_names', $list ), 'is_string' ) );
	}

	/**
	 * Suspicious administrators: made outside WordPress, odd names, never signed in. Listed, never changed.
	 *
	 * @param array $st The state.
	 * @return bool
	 */
	private static function admins_check( array &$st ) {
		$admins = self::admins();
		$known  = get_option( DoctorX_Hardening_Scan::ADMINS, array() );
		$fresh  = ! is_array( $known ) || ! isset( $known['ids'] );
		if ( $fresh ) {
			$known = array(
				'ids'   => array_keys( $admins ),
				'since' => time(),
			);
			update_option( DoctorX_Hardening_Scan::ADMINS, $known, true );
			$st['af'] = 1; // Kept when the scan starts again (see DoctorX_Hardening_Scan::step()): listed in this scan.
		}
		$fix = __( 'If nobody here made this administrator, take the role away or remove the account under Users, then change every administrator\'s password. The scan changes nothing itself. If you know the account, choose Ignore always.', 'doctorx-hardening' );
		foreach ( $admins as $id => $u ) {
			$where = $u->user_login . ' (#' . $id . ')';
			if ( ! in_array( (int) $id, array_map( 'intval', $known['ids'] ), true ) ) {
				/* translators: %s: login name */
				self::add( $st, 'admins', 'high', $where, sprintf( __( 'The administrator %s was not made through WordPress (for example it was written straight into the database).', 'doctorx-hardening' ), $u->user_login ), $fix, 'outside', '', 'outside' );
			}
			foreach ( self::odd_name_patterns() as $re ) {
				if ( 1 === preg_match( $re, $u->user_login ) ) {
					/* translators: %s: login name */
					self::add( $st, 'admins', 'medium', $where, sprintf( __( 'The administrator name %s looks like the names attackers give the accounts they add.', 'doctorx-hardening' ), $u->user_login ), $fix, 'odd', '', 'odd' );
					break;
				}
			}
			$month = time() - 30 * DAY_IN_SECONDS;
			if ( (int) $known['since'] < $month && strtotime( $u->user_registered . ' UTC' ) < $month && ! get_user_meta( $id, DoctorX_Hardening_Scan::SIGNED, true ) && ! get_user_meta( $id, 'session_tokens', true ) ) {
				/* translators: %s: login name */
				self::add( $st, 'admins', 'low', $where, sprintf( __( 'The administrator %s has not signed in for at least 30 days.', 'doctorx-hardening' ), $u->user_login ), __( 'An administrator account nobody uses is a door left open. If it is not needed, give it a lower role or remove it.', 'doctorx-hardening' ), 'unused', '', 'unused' );
			}
		}
		self::note(
			$st,
			'admins',
			'checked',
			$fresh || ! empty( $st['af'] )
				/* translators: %d: number of administrators */
				? sprintf( _n( '%d administrator listed. From the next scan on, an administrator made outside WordPress is reported.', '%d administrators listed. From the next scan on, an administrator made outside WordPress is reported.', count( $admins ), 'doctorx-hardening' ), count( $admins ) )
				/* translators: %d: number of administrators */
				: sprintf( _n( '%d administrator checked.', '%d administrators checked.', count( $admins ), 'doctorx-hardening' ), count( $admins ) )
		);
		return true;
	}

	/* ------------------------------------------------------------------ old versions */

	/**
	 * Old versions: updates WordPress already knows about (no request here), and plugins closed on WordPress.org.
	 *
	 * @param array $st    The state.
	 * @param float $until Stop by.
	 * @return bool
	 */
	private static function versions( array &$st, $until ) {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$cur = $st['cur'];
		if ( empty( $cur['listed'] ) ) {
			$core  = get_site_transient( 'update_core' );
			$known = is_object( $core ) && isset( $core->updates );
			if ( $known ) {
				foreach ( (array) $core->updates as $u ) {
					if ( is_object( $u ) && isset( $u->response, $u->current ) && 'upgrade' === $u->response && version_compare( (string) $u->current, DoctorX_Hardening_Core_Sums::version(), '>' ) ) {
						/* translators: 1: new version, 2: this version */
						self::add( $st, 'versions', 'high', 'WordPress', sprintf( __( 'WordPress %1$s is out. This site runs %2$s.', 'doctorx-hardening' ), $u->current, DoctorX_Hardening_Core_Sums::version() ), __( 'Update WordPress under Dashboard → Updates.', 'doctorx-hardening' ), (string) $u->current );
						break;
					}
				}
			}
			$plugins = get_plugins();
			$pu      = get_site_transient( 'update_plugins' );
			$known   = $known && is_object( $pu );
			$resp    = is_object( $pu ) && isset( $pu->response ) ? (array) $pu->response : array();
			$none    = is_object( $pu ) && isset( $pu->no_update ) ? (array) $pu->no_update : array();
			foreach ( $resp as $file => $u ) {
				if ( isset( $plugins[ $file ] ) && is_object( $u ) && isset( $u->new_version ) ) {
					/* translators: 1: plugin, 2: this version, 3: new version */
					self::add( $st, 'versions', 'medium', 'wp-content/plugins/' . $file, sprintf( __( 'An update is waiting for the plugin %1$s (%2$s to %3$s).', 'doctorx-hardening' ), $plugins[ $file ]['Name'], $plugins[ $file ]['Version'], $u->new_version ), __( 'Update it under Plugins.', 'doctorx-hardening' ), (string) $u->new_version );
				}
			}
			$tu     = get_site_transient( 'update_themes' );
			$known  = $known && is_object( $tu );
			$themes = wp_get_themes();
			foreach ( is_object( $tu ) && isset( $tu->response ) ? (array) $tu->response : array() as $slug => $u ) {
				$u = (array) $u;
				if ( isset( $themes[ $slug ], $u['new_version'] ) ) {
					/* translators: 1: theme, 2: this version, 3: new version */
					self::add( $st, 'versions', get_stylesheet() === $slug || get_template() === $slug ? 'medium' : 'low', 'wp-content/themes/' . $slug, sprintf( __( 'An update is waiting for the theme %1$s (%2$s to %3$s).', 'doctorx-hardening' ), $themes[ $slug ]->get( 'Name' ), $themes[ $slug ]->get( 'Version' ), $u['new_version'] ), __( 'Update it under Appearance → Themes.', 'doctorx-hardening' ), (string) $u['new_version'] );
				}
			}
			// Plugins WordPress.org knows nothing of in its last answer, that look like WordPress.org plugins: closed?
			$ask = array();
			foreach ( $plugins as $file => $p ) {
				$slug = dirname( $file );
				if ( '.' === $slug || isset( $resp[ $file ] ) || isset( $none[ $file ] ) || ( ! empty( $p['UpdateURI'] ) && false === strpos( (string) $p['UpdateURI'], 'wordpress.org' ) ) || ! file_exists( WP_PLUGIN_DIR . '/' . $slug . '/readme.txt' ) ) {
					continue;
				}
				$ask[ $file ] = $slug;
			}
			$cur = array(
				'listed' => 1,
				'known'  => $known ? 1 : 0,
				'ask'    => array_slice( $ask, 0, self::MAX_ASKS, true ),
				'more'   => max( 0, count( $ask ) - self::MAX_ASKS ),
				'asked'  => 0,
				'closed' => 0,
			);
		}
		foreach ( $cur['ask'] as $file => $slug ) {
			if ( microtime( true ) >= $until ) {
				$st['cur'] = $cur;
				return false;
			}
			unset( $cur['ask'][ $file ] );
			$res = self::get( 'https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request%5Bslug%5D=' . rawurlencode( $slug ) . '&request%5Bfields%5D%5Bsections%5D=0' );
			++$cur['asked'];
			if ( is_wp_error( $res ) ) {
				continue;
			}
			$body = json_decode( (string) wp_remote_retrieve_body( $res ), true );
			if ( is_array( $body ) && ( ! empty( $body['closed'] ) || ( isset( $body['error'] ) && 'closed' === $body['error'] ) ) ) {
				++$cur['closed'];
				/* translators: %s: plugin slug */
				self::add( $st, 'versions', 'high', 'wp-content/plugins/' . $file, sprintf( __( 'The plugin %s was closed on WordPress.org. It gets no more updates, and a plugin is often closed for a security problem.', 'doctorx-hardening' ), $slug ), __( 'Replace it with a plugin that is kept up to date, or remove it.', 'doctorx-hardening' ), 'closed', '', 'closed' );
			}
		}
		$text = $cur['known'] ? __( 'Updates checked against WordPress\'s last update check.', 'doctorx-hardening' ) : __( 'WordPress has not checked for updates yet, so updates were not all checked.', 'doctorx-hardening' );
		/* translators: %d: number of plugins */
		$text .= ' ' . sprintf( _n( '%d plugin asked about at WordPress.org (closed or not).', '%d plugins asked about at WordPress.org (closed or not).', (int) $cur['asked'], 'doctorx-hardening' ), (int) $cur['asked'] );
		if ( $cur['more'] ) {
			/* translators: %d: number of plugins */
			$text .= ' ' . sprintf( _n( '%d more was not asked about in this scan.', '%d more were not asked about in this scan.', (int) $cur['more'], 'doctorx-hardening' ), (int) $cur['more'] );
		}
		self::note( $st, 'versions', 'checked', $text );
		return true;
	}

	/* ------------------------------------------------------------------ weak passwords */

	/** @return string[] The commonest passwords (only compared on this site, never sent anywhere). */
	public static function weak_passwords() {
		$list = array( '123456', 'password', '12345678', 'qwerty', '123456789', '12345', '1234', '111111', '1234567', 'dragon', '123123', 'baseball', 'abc123', 'football', 'monkey', 'letmein', '696969', 'shadow', 'master', '666666', 'qwertyuiop', '123321', 'mustang', '1234567890', 'michael', '654321', 'superman', '1qaz2wsx', '7777777', '121212', '000000', 'qazwsx', '123qwe', 'killer', 'trustno1', 'jordan', 'jennifer', 'zxcvbnm', 'asdfgh', 'hunter', 'sunshine', 'iloveyou', 'charlie', 'welcome', 'admin', 'admin123', 'administrator', 'password1', 'Password1', 'passw0rd', 'P@ssw0rd', 'wordpress', 'changeme', 'test', 'test123', 'secret', 'root', 'pass', 'qwerty123', '1q2w3e4r' );
		/**
		 * The commonest passwords: an administrator whose password is one of them is an issue. Compared on this site
		 * with wp_check_password() only.
		 *
		 * @param string[] $list The shipped list.
		 */
		return array_values( array_unique( array_filter( array_map( 'strval', (array) apply_filters( 'doctorx_hardening_scan_weak_passwords', $list ) ), 'strlen' ) ) );
	}

	/**
	 * Weak administrator passwords: each administrator's stored hash against the commonest passwords and their own
	 * name, on this site only.
	 *
	 * @param array $st    The state.
	 * @param float $until Stop by.
	 * @return bool
	 */
	private static function passwords( array &$st, $until ) {
		$cur   = array_merge( array( 'u' => 0, 'p' => 0 ), $st['cur'] );
		$ids   = array_keys( self::admins() );
		$words = self::weak_passwords();
		while ( isset( $ids[ $cur['u'] ] ) ) {
			$u = get_userdata( $ids[ $cur['u'] ] );
			if ( $u ) {
				$try = array_values( array_unique( array_merge( array( $u->user_login, $u->user_login . '123', $u->user_login . '1', strrev( $u->user_login ) ), $words ) ) );
				for ( $p = (int) $cur['p']; $p < count( $try ); $p++ ) {
					if ( microtime( true ) >= $until ) {
						$cur['p']  = $p;
						$st['cur'] = $cur;
						return false;
					}
					if ( wp_check_password( $try[ $p ], $u->user_pass ) ) {
						/* translators: %s: login name */
						self::add( $st, 'passwords', 'high', $u->user_login . ' (#' . $u->ID . ')', sprintf( __( 'The administrator %s uses one of the commonest passwords, or their own name.', 'doctorx-hardening' ), $u->user_login ), __( 'Change the password to a long one only this person knows (Users → Profile), and switch on two-step sign-in.', 'doctorx-hardening' ), md5( $u->user_pass ) );
						break;
					}
				}
			}
			++$cur['u'];
			$cur['p'] = 0;
		}
		/* translators: 1: number of administrators, 2: number of passwords */
		self::note( $st, 'passwords', 'checked', sprintf( _n( '%1$d administrator checked against %2$d common passwords, on this site only.', '%1$d administrators checked against %2$d common passwords, on this site only.', count( $ids ), 'doctorx-hardening' ), count( $ids ), count( $words ) ) );
		return true;
	}

	/* ------------------------------------------------------------------ WordPress's own files */

	/**
	 * WordPress files changed or missing, against WordPress.org's checksums (the code the activity record's daily
	 * check uses too).
	 *
	 * @param array $st    The state.
	 * @param float $until Stop by.
	 * @return bool
	 */
	private static function core( array &$st, $until ) {
		$cur = array_merge( array( 'from' => 0, 'n' => 0 ), $st['cur'] );
		$res = DoctorX_Hardening_Core_Sums::compare( (int) $cur['from'], $until );
		if ( is_wp_error( $res ) ) {
			self::note( $st, 'core', 'not', __( 'Not checked:', 'doctorx-hardening' ) . ' ' . $res->get_error_message() );
			return true;
		}
		$fix = __( 'Restore it from WordPress.org with the button (the file as it is now is kept first in uploads/doctorx-hardening-scan), or reinstall WordPress under Dashboard → Updates.', 'doctorx-hardening' );
		foreach ( $res['files'] as $f ) {
			if ( self::excluded( $f['file'] ) ) {
				continue;
			}
			if ( 'modified' === $f['issue'] ) {
				self::add( $st, 'core', 'high', $f['file'], __( 'A WordPress file is not the same as WordPress.org\'s copy.', 'doctorx-hardening' ), $fix, (string) $f['actual_hash'], 'core' );
			} elseif ( 'missing' === $f['issue'] ) {
				self::add( $st, 'core', 'medium', $f['file'], __( 'A WordPress file is missing.', 'doctorx-hardening' ), $fix, 'missing', 'core' );
			} else {
				self::add( $st, 'core', 'low', $f['file'], __( 'A WordPress file cannot be read, so it was not checked.', 'doctorx-hardening' ), __( 'Check the file\'s permissions: the web server must be able to read it.', 'doctorx-hardening' ), 'unreadable' );
			}
		}
		$cur['n'] += (int) $res['checked'];
		if ( $res['next'] >= 0 ) {
			$cur['from'] = (int) $res['next'];
			$st['cur']   = $cur;
			return false;
		}
		/* translators: 1: number of files, 2: WordPress version, 3: languages */
		self::note( $st, 'core', 'checked', sprintf( __( '%1$d files compared with WordPress.org\'s checksums for WordPress %2$s (%3$s).', 'doctorx-hardening' ), $cur['n'], DoctorX_Hardening_Core_Sums::version(), implode( ', ', $res['locales'] ) ) );
		return true;
	}

	/**
	 * Unknown files among WordPress's own: in wp-admin, wp-includes, and PHP files in the main folder.
	 *
	 * @param array $st    The state.
	 * @param float $until Stop by.
	 * @return bool
	 */
	private static function core_unknown( array &$st, $until ) {
		self::$ign = null; // The ignored issues are read again in each step (see link_named()).
		$known     = DoctorX_Hardening_Core_Sums::known();
		if ( is_wp_error( $known ) ) {
			self::note( $st, 'core_unknown', 'not', __( 'Not checked:', 'doctorx-hardening' ) . ' ' . $known->get_error_message() );
			return true;
		}
		$root = self::root();
		/**
		 * Files in the site's main folder, wp-admin or wp-includes that are not WordPress's own but are expected
		 * (paths from the main folder).
		 *
		 * @param string[] $paths wp-config.php and the files other security plugins put there.
		 */
		$extra = (array) apply_filters( 'doctorx_hardening_scan_core_extra', array( 'wp-config.php', 'wordfence-waf.php', '.maintenance' ) );
		$cur   = array_merge( array( 'stack' => null, 'n' => 0, 'seen' => array(), 'shut' => array(), 'at' => array(), 'via' => array(), 'links' => array() ), $st['cur'] );
		// wp-admin and wp-includes as the disk names them: a link inside them that leads back into them is not followed.
		$tops = array( self::real_dir( $root . 'wp-includes' ), self::real_dir( $root . 'wp-admin' ) );
		$site = self::real_dir( $root );
		// The folders the malware check (run after this one) goes through on its own, when it is in this scan:
		// wp-content and the uploads folder, wherever they are, and the main folder's other folders it takes.
		$set     = DoctorX_Hardening_Scan::settings();
		$up_dir  = wp_upload_dir( null, false );
		$others  = isset( $st['todo'] ) && in_array( 'malware', (array) $st['todo'], true ) ? array( self::real_dir( wp_normalize_path( WP_CONTENT_DIR ) ), self::real_dir( wp_normalize_path( $up_dir['basedir'] ) ) ) : null;
		$outside = ! empty( $set['outside'] );
		$ignored = null; // The ignored issues, read in this step when first needed (see via_named()).
		// The folders the malware check walks on its own, to know where it reads a folder (see own_at()).
		$walks = null;
		if ( null !== $others ) {
			$w_up  = trailingslashit( wp_normalize_path( $up_dir['basedir'] ) );
			$w_top = array_values( array_unique( array( trailingslashit( wp_normalize_path( WP_CONTENT_DIR ) ), $w_up ) ) );
			$walks = array( $site, $outside, $w_up, $w_top, array_map( array( __CLASS__, 'real_dir' ), $w_top ) );
		}
		if ( null === $cur['stack'] ) {
			// '' is the main folder, gone through first: only its own PHP files (its other folders are not WordPress's).
			$cur['stack'] = array( 'wp-includes', 'wp-admin', '' );
		}
		while ( $cur['stack'] ) {
			if ( microtime( true ) >= $until ) {
				$st['cur'] = $cur;
				return false;
			}
			$dir  = (string) array_pop( $cur['stack'] );
			$from = isset( $cur['at'][ $dir ] ) ? (int) $cur['at'][ $dir ] : 0; // Where the last step stopped in it.
			unset( $cur['at'][ $dir ] );
			$here = '' === $dir ? $root : $root . $dir;
			$real = '' === $dir ? '' : self::real_dir( $here );
			$via  = '' === $dir ? '' : self::via_link( $cur, $dir );
			if ( 0 === $from && '' !== $real && self::walked( $cur, $real, 'core', $dir ) ) {
				continue; // Already gone through, by way of a link.
			}
			$list = self::list_dir( $here );
			if ( null === $list ) {
				if ( '' !== $dir ) {
					// A folder the scan cannot open is named, and the walk goes on.
					self::folder_unread( $st, $cur, 'core_unknown', $here );
				}
				continue;
			}
			// A folder the malware check reads in its own place, all but what is left out of the scan there
			// (Settings): only the files left out are looked at here (it is gone through for those, see below).
			$mal = '' !== $via && '' !== $real && null !== $walks && ! self::under( $real, $tops ) ? self::own_at( $real, false, '', '', $walks ) : null;
			if ( '' !== $real && ! self::under( $real, $tops ) ) {
				// Reached by way of a link (a walk goes into wp-admin and wp-includes only from their own top, so
				// their folders, about 500, take no room in the walk's memory). One gone through for the files left
				// out of the scan only is remembered with the other such walks (see seen_add()). Gone through before
				// under a path that left out some of what this one reads: what was read then is not looked at again
				// (see read_by()), also in the next step.
				if ( 0 === $from ) {
					unset( $cur['cc'][ $dir ] );
					$before = self::read_before( $cur, $real, array( 'core', 'corep' ) );
					if ( $before ) {
						$cur['cc'][ $dir ] = $before;
					}
				}
				self::seen_add( $cur, $real, null === $mal ? 'core' : 'corep', $dir );
			}
			for ( $i = $from; $i < count( $list ); $i++ ) {
				if ( $i > $from && microtime( true ) >= $until ) {
					// One file at a time: a file that never ends takes a while to fingerprint.
					$cur['at'][ $dir ] = $i;
					$cur['stack'][]    = $dir;
					$st['cur']         = $cur;
					return false;
				}
				$name = $list[ $i ];
				if ( '.' === $name || '..' === $name ) {
					continue;
				}
				if ( '' === $dir ) {
					if ( ! is_file( $root . $name ) || ! self::is_php( $name ) ) {
						continue;
					}
					++$cur['n'];
					if ( ! isset( $known[ $name ] ) && ! in_array( $name, $extra, true ) && ! self::excluded( $name ) ) {
						/* translators: %s: file */
						self::add( $st, 'core_unknown', 'high', $name, sprintf( __( 'An unknown PHP file is in the site\'s main folder: %s.', 'doctorx-hardening' ), $name ), __( 'If you or your host did not put it there, look at it and delete it. A file planted next to WordPress\'s own is a common backdoor.', 'doctorx-hardening' ), self::fingerprint( $root . $name ) );
					}
					continue;
				}
				$rel  = $dir . '/' . $name;
				$path = $root . $rel;
				if ( self::excluded( $rel ) ) {
					continue;
				}
				if ( is_dir( $path ) ) {
					// PHP and the web server go through links: a linked folder is gone into, once (see follow()). A
					// linked file is looked at like any other. A folder of wp-admin or wp-includes that a linked
					// folder holds (a link to a folder that holds the site) is left to their own walk.
					$up   = '';
					$full = false;
					$sub  = self::real_dir( $path );
					$mine = ! self::under( $sub, $tops );
					// Where the malware check reads it in its own place (see own_at()), or null.
					$at   = $mine && null !== $walks ? self::own_at( $sub, false, $root . $dir . '/', '', $walks ) : null;
					$part = null !== $at && self::left_under( $at, $rel );
					if ( $mine && ( $sub === $site || ( null !== $at && ! $part ) ) ) {
						// The site's main folder, or a folder the malware check goes through on its own (by way of a
						// link, also from a folder outside the site): its files are looked at in their own place, not
						// named here as unknown WordPress files. A link to it is named once. A folder the malware
						// check does not go through (also one left out of the scan, or in one, see own_at()) is walked
						// here, so a file in it is never left unread. So is one in which a path is left out of the
						// scan, for the files left out there only (see $mal).
						if ( is_link( $path ) ) {
							self::link_in( $st, $cur, $path, $sub, $sub === $site );
						}
						continue;
					}
					if ( $part && is_link( $path ) ) {
						self::link_in( $st, $cur, $path, $sub, false, true );
					}
					$linked = is_link( $path );
					$only   = $part ? $at . '/' : null; // Such a walk has a memory of its own (see follow()).
					if ( $linked ? self::follow( $cur, $root . $dir . '/', $path, 'core', $tops, $up, $full, null, $only ) : ! self::walked( $cur, $sub, 'core', $rel ) && ( self::under( $real, $tops ) || ! self::under( $sub, $tops ) ) ) {
						if ( $linked && '' === $via ) {
							// The files found through it are named up to VIA_NAMED (and MAX_NAMED in all); the others are
							// counted (see via_named()).
							$cur['via'][ $rel ] = array( 0, 0, 0, '', 0 );
						}
						$cur['stack'][] = $rel;
					} elseif ( '' !== $up ) {
						self::link_up( $st, $cur, 'core_unknown', $path, $up, false );
					} elseif ( $full ) {
						self::link_many( $st, $cur, 'core_unknown', $path );
					}
					continue;
				}
				if ( null !== $mal && ! self::excluded( $mal . '/' . $name ) ) {
					continue; // Read by the malware check in its own place.
				}
				if ( isset( $cur['cc'][ $dir ] ) && self::read_by( $cur['cc'][ $dir ], $name, null === $mal ? null : true ) ) {
					continue;
				}
				++$cur['n'];
				if ( isset( $known[ $rel ] ) || in_array( $rel, $extra, true ) ) {
					continue;
				}
				$php = self::is_php( $name );
				if ( ! $php && in_array( $name, array( 'error_log', 'php_errorlog', '.htaccess', '.user.ini', 'php.ini', '.DS_Store' ), true ) ) {
					continue;
				}
				if ( '' !== $via && ! self::via_named( $cur, $via, $rel, $path, $php, $ignored ) ) {
					continue;
				}
				if ( $php ) {
					/* translators: %s: file */
					self::add( $st, 'core_unknown', 'high', $rel, __( 'An unknown PHP file is among WordPress\'s own files.', 'doctorx-hardening' ), __( 'WordPress.org does not list this file for this version. If you or your host did not put it there, look at it and delete it.', 'doctorx-hardening' ), self::fingerprint( $path ) );
				} else {
					self::add( $st, 'core_unknown', 'low', $rel, __( 'An unknown file is among WordPress\'s own files.', 'doctorx-hardening' ), __( 'WordPress.org does not list this file for this version. It is probably left over from an older version: delete it if you do not need it.', 'doctorx-hardening' ), self::fingerprint( $path ) );
				}
			}
			unset( $cur['cc'][ $dir ] );
		}
		foreach ( $cur['via'] as $link => $c ) {
			if ( '' !== (string) $link && ! empty( $c[0] ) && $c[1] + $c[2] > 0 ) {
				self::via_more( $st, (string) $link, (int) $c[0], (int) $c[1], (int) $c[2], (string) $c[3] );
			}
		}
		if ( isset( $cur['via'][''] ) && $cur['via'][''][1] + $cur['via'][''][2] > 0 ) {
			self::via_over( $st, $cur['via'][''] );
		}
		/* translators: %d: number of files */
		$text = sprintf( _n( '%d file looked at in wp-admin, wp-includes and the main folder.', '%d files looked at in wp-admin, wp-includes and the main folder.', (int) $cur['n'], 'doctorx-hardening' ), (int) $cur['n'] );
		self::note( $st, 'core_unknown', 'checked', $text . self::shut_note( $cur, 'core_unknown' ) );
		return true;
	}

	/* ------------------------------------------------------------------ plugins and themes */

	/**
	 * The published checksums of a plugin or theme: WordPress.org's for its plugins, or those given through the filter.
	 *
	 * @param string $type 'plugin' or 'theme'.
	 * @param string $slug The folder.
	 * @param string $ver  The version.
	 * @param array  $head The header.
	 * @return array|null path => list of hashes (md5 or sha256), or null when none are known.
	 */
	private static function package_hashes( $type, $slug, $ver, $head ) {
		/**
		 * Published hashes for a plugin or theme, for packages WordPress.org has no checksums for (a package
		 * installed from a zip, whose hash list can be given here). Answer path => md5 or sha256 (or a list
		 * of them), paths from the package's folder. Null: not known.
		 *
		 * @param array|null $hashes null.
		 * @param string     $type   'plugin' or 'theme'.
		 * @param string     $slug   The folder.
		 * @param string     $ver    The installed version.
		 */
		$given = apply_filters( 'doctorx_hardening_scan_package_hashes', null, $type, $slug, $ver );
		if ( is_array( $given ) ) {
			$out = array();
			foreach ( $given as $path => $h ) {
				$out[ ltrim( wp_normalize_path( (string) $path ), '/' ) ] = self::as_list( $h );
			}
			return $out;
		}
		if ( 'theme' === $type || '' === (string) $ver || ( ! empty( $head['UpdateURI'] ) && false === strpos( (string) $head['UpdateURI'], 'wordpress.org' ) ) ) {
			return null;
		}
		$res = self::get( 'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode( $slug ) . '/' . rawurlencode( $ver ) . '.json', array( 'timeout' => 20, 'limit_response_size' => 16 * MB_IN_BYTES ) );
		if ( is_wp_error( $res ) || 200 !== (int) wp_remote_retrieve_response_code( $res ) ) {
			return null;
		}
		$json = json_decode( (string) wp_remote_retrieve_body( $res ), true );
		if ( ! is_array( $json ) || empty( $json['files'] ) || ! is_array( $json['files'] ) ) {
			return null;
		}
		$out = array();
		foreach ( $json['files'] as $path => $h ) {
			$out[ (string) $path ] = array_merge( isset( $h['md5'] ) ? self::as_list( $h['md5'] ) : array(), isset( $h['sha256'] ) ? self::as_list( $h['sha256'] ) : array() );
		}
		return $out;
	}

	/**
	 * A hash or a list of them, as a list.
	 *
	 * @param mixed $h What was given.
	 * @return string[]
	 */
	public static function as_list( $h ) {
		return array_values( array_filter( array_map( 'strtolower', array_map( 'strval', is_array( $h ) ? $h : array( $h ) ) ) ) );
	}

	/**
	 * Does a file match one of its published hashes?
	 *
	 * @param string   $path   The file.
	 * @param string[] $hashes md5 or sha256 hashes.
	 * @return bool
	 */
	private static function hash_ok( $path, $hashes ) {
		$md5 = null;
		$sha = null;
		foreach ( $hashes as $h ) {
			if ( 32 === strlen( $h ) ) {
				$md5 = null === $md5 ? (string) DoctorX_Hardening_Core_Sums::file_hash( $path ) : $md5;
				if ( $md5 === $h ) {
					return true;
				}
			} elseif ( 64 === strlen( $h ) ) {
				$sha = null === $sha ? (string) DoctorX_Hardening_Core_Sums::file_hash( $path, 'sha256' ) : $sha;
				if ( $sha === $h ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * Plugin or theme files against their published checksums. Files that match need no malware check; the
	 * malware check reads only the others in a package that was checked here.
	 *
	 * @param array  $st    The state.
	 * @param float  $until Stop by.
	 * @param string $type  'plugin' or 'theme'.
	 * @return bool
	 */
	private static function packages( array &$st, $until, $type ) {
		$check = 'plugin' === $type ? 'plugins' : 'themes';
		$list  = array();
		if ( 'plugin' === $type ) {
			if ( ! function_exists( 'get_plugins' ) ) {
				require_once ABSPATH . 'wp-admin/includes/plugin.php';
			}
			foreach ( get_plugins() as $file => $head ) {
				$slug = dirname( $file );
				if ( '.' !== $slug ) {
					$list[ $slug ] = array( 'dir' => WP_PLUGIN_DIR . '/' . $slug, 'ver' => (string) $head['Version'], 'head' => $head, 'name' => (string) $head['Name'] );
				}
			}
		} else {
			foreach ( wp_get_themes() as $slug => $theme ) {
				$list[ (string) $slug ] = array(
					'dir'  => $theme->get_stylesheet_directory(),
					'ver'  => (string) $theme->get( 'Version' ),
					'head' => array( 'AuthorURI' => (string) $theme->get( 'AuthorURI' ), 'Author' => (string) $theme->get( 'Author' ), 'PluginURI' => (string) $theme->get( 'ThemeURI' ) ),
					'name' => (string) $theme->get( 'Name' ),
				);
			}
		}
		ksort( $list );
		$slugs = array_keys( $list );
		$cur   = array_merge( array( 'i' => 0, 'f' => 0, 'n' => 0, 'ok' => array(), 'not' => array(), 'bad' => array() ), $st['cur'] );
		$did   = 0; // Files hashed in this step.
		while ( isset( $slugs[ $cur['i'] ] ) ) {
			$slug = $slugs[ $cur['i'] ];
			$p    = $list[ $slug ];
			$sums = self::package_hashes( $type, $slug, $p['ver'], $p['head'] );
			if ( null === $sums ) {
				$cur['not'][] = $p['name'];
				++$cur['i'];
				continue;
			}
			$paths = array_keys( $sums );
			$base  = trailingslashit( wp_normalize_path( $p['dir'] ) );
			for ( $f = (int) $cur['f']; $f < count( $paths ); $f++ ) {
				// After every file: one that never ends takes a while to hash.
				if ( $did && microtime( true ) >= $until ) {
					$cur['f']  = $f;
					$st['cur'] = $cur;
					return false;
				}
				$path = $base . $paths[ $f ];
				if ( false !== strpos( $paths[ $f ], '..' ) || ! is_file( $path ) ) {
					continue;
				}
				++$cur['n'];
				++$did;
				if ( self::hash_ok( $path, $sums[ $paths[ $f ] ] ) ) {
					continue;
				}
				$cur['bad'][] = $paths[ $f ];
				if ( ! self::excluded( self::rel( $path ) ) ) {
					/* translators: 1: plugin or theme name */
					self::add( $st, $check, 'medium', self::rel( $path ), sprintf( __( 'A file of %s is not the same as the published copy.', 'doctorx-hardening' ), $p['name'] ), __( 'If you did not change it, update or reinstall the plugin or theme to put the published copy back, then look at what was changed.', 'doctorx-hardening' ), self::fingerprint( $path ) );
				}
			}
			// The files that matched need no malware check: the malware check reads only the rest of this folder.
			$cur['ok'][ self::rel( $p['dir'] ) ] = 1;
			$st['clean'][ self::rel( $p['dir'] ) ] = self::unmatched( $base, $sums, $cur['bad'] );
			++$cur['i'];
			$cur['f']   = 0;
			$cur['bad'] = array();
		}
		$text = sprintf(
			/* translators: 1: number of files, 2: number of plugins or themes */
			_n( '%1$d file of %2$d package compared with its published checksums.', '%1$d files of %2$d packages compared with their published checksums.', count( $cur['ok'] ), 'doctorx-hardening' ),
			(int) $cur['n'],
			count( $cur['ok'] )
		);
		if ( $cur['not'] ) {
			$text .= ' ' . ( 'plugin' === $type
				/* translators: %s: names */
				? sprintf( __( 'Not checked (no published checksums): %s.', 'doctorx-hardening' ), implode( ', ', $cur['not'] ) )
				/* translators: %s: names */
				: sprintf( __( 'Not checked: WordPress.org publishes no checksums for themes (%s). Their files are still read by the malware check.', 'doctorx-hardening' ), implode( ', ', $cur['not'] ) ) );
		}
		self::note( $st, $check, $cur['ok'] ? 'checked' : 'not', $text );
		return true;
	}

	/**
	 * The files of a checked package that the malware check must still read: the PHP files that did not match and
	 * those the published list does not name, and every server settings file (.htaccess, .user.ini, php.ini), which
	 * the check always reads, whatever the list says.
	 *
	 * @param string   $base The package's folder, with a slash.
	 * @param array    $sums path => hashes.
	 * @param string[] $bad  The listed files that did not match.
	 * @return string[] Paths from the package's folder (or ['*'] for all: when there are too many, when the package
	 *                  holds a link, which may lead anywhere, or a folder the scan cannot open, which the malware
	 *                  check then names).
	 */
	private static function unmatched( $base, $sums, $bad ) {
		$bad = array_fill_keys( $bad, 1 );
		$out = array();
		try {
			$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $base, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::SELF_FIRST );
			foreach ( $it as $file ) {
				if ( $file->isLink() || ( $file->isDir() && ( ! $file->isReadable() || ! $file->isExecutable() ) ) ) {
					return array( '*' );
				}
				$set = $file->isFile() && self::is_settings( $file->getFilename() );
				if ( ! $file->isFile() || ( ! $set && ! self::is_php( $file->getFilename() ) ) ) {
					continue;
				}
				$rel = substr( wp_normalize_path( $file->getPathname() ), strlen( $base ) );
				if ( $set || ! isset( $sums[ $rel ] ) || isset( $bad[ $rel ] ) ) {
					$out[] = $rel;
					if ( count( $out ) > 500 ) {
						return array( '*' );
					}
				}
			}
		} catch ( \Throwable $e ) {
			// A folder that could not be opened part way down: the whole package is walked instead.
			return array( '*' );
		}
		return $out;
	}

	/* ------------------------------------------------------------------ malware */

	/**
	 * Malware signatures and suspicious file contents: every PHP file under wp-content (and the uploads folder,
	 * wherever it is), except the files of a package that matched its published checksums, and the PHP files in the
	 * site's main folder such as wp-config.php (WordPress's own there are left to the core check when it is ticked).
	 * With "outside" on, the other folders in the main folder too (all but wp-admin and wp-includes), as Wordfence
	 * does with "Scan files outside your WordPress installation". Any PHP file in uploads is an issue. Server
	 * settings files (.htaccess, .user.ini, php.ini) are read everywhere the walk goes, in matched packages too.
	 *
	 * PHP and the web server go through links, and so does the walk: a linked file is read like any other, and a
	 * linked folder is walked like any other, once (see follow()), as Wordfence does. A folder the scan cannot open,
	 * or a file it cannot read, is named, and the walk goes on. No read goes past the size limit, whatever size the
	 * disk gives (see read_capped()).
	 *
	 * @param array $st    The state.
	 * @param float $until Stop by.
	 * @return bool
	 */
	private static function malware( array &$st, $until ) {
		self::$near = array(); // The settings files read for translation files are kept for this step only.
		self::$ign  = null;    // So are the ignored issues (see up_named()).
		$up      = wp_upload_dir( null, false );
		$uploads = trailingslashit( wp_normalize_path( $up['basedir'] ) );
		$content = trailingslashit( wp_normalize_path( WP_CONTENT_DIR ) );
		// Walked on their own: never again from the main folder or through a link. The uploads folder always has its
		// own walk, so the files in it are always known as uploads, also when it is a link to a folder elsewhere (as
		// Trellis and Capistrano make it) and when another folder is a link to it.
		$tops = array_values( array_unique( array( $content, $uploads ) ) );
		// The same folders as the disk names them, so a wp-content spelled another way (a link in its path, "..")
		// is still known when the main folder's walk comes to it, and never read twice.
		$real_tops = array_map( array( __CLASS__, 'real_dir' ), $tops );
		$real_up   = self::real_dir( $uploads );
		$set     = DoctorX_Hardening_Scan::settings();
		$outside = ! empty( $set['outside'] );
		// The folders this walk goes through on its own: $tops (wherever they are) and the ones of the main folder it
		// takes. A link to one of them is not followed, so their files are read once, in their own place (see
		// follow()). wp-admin and wp-includes, where it reads only the settings files, count only for a link in them
		// that leads up to them, or that is walked for its settings files too. A link in the uploads folder to a folder
		// of the main folder is followed: its files are read as uploads (any PHP file there is an issue), as the web
		// server shows them (one into wp-content is named too, see link_content()). So is a link to a folder its own
		// walk would not read: left out of the scan (Settings), or in a folder it cannot open on the way (see
		// main_reads()), or one that walk has to leave out (see later_links() and dropped()). One to a folder in which
		// a path is left out of the scan is followed for the files left out there only (see left_under()). Given the
		// folder, as the disk names it with a slash: its path as its own walk reaches it, from the main folder without a
		// slash, or null when no walk of its own reads it.
		$site_dir = self::real_dir( self::root() );
		$walks    = array( $site_dir, $outside, $uploads, $tops, $real_tops );
		$own      = function ( $real, $holds, $from, $mode ) use ( $walks ) {
			return self::own_at( $real, $holds, $from, $mode, $walks );
		};
		$ctx = array( $real_tops, $uploads, $real_up ); // For a folder the walk has to leave out (see dropped()).
		// WordPress's own files in the main folder are left to the core check, but only when it really compared them
		// with WordPress.org's copies in this scan (no checksums, a beta or WordPress.org out of reach: they are read
		// here). The checks the scan began with count, not those ticked now (Settings can change while it runs).
		$core_done  = isset( $st['todo'] ) && in_array( 'core', (array) $st['todo'], true ) && isset( $st['notes']['core']['state'] ) && 'checked' === $st['notes']['core']['state'];
		$core_files = $core_done ? self::core_root_files() : array();
		// The unknown-files check (run before this one) walks wp-admin and wp-includes too, and named a link up in
		// them itself, but only when it went through them (no checksums from WordPress.org: it did not).
		$core_walk = isset( $st['notes']['core_unknown']['state'] ) && 'checked' === $st['notes']['core_unknown']['state'];
		$core_dirs = array( trailingslashit( self::root() ) . 'wp-admin/', trailingslashit( self::root() ) . 'wp-includes/' );
		$cur        = array_merge(
			array(
				'stack'   => null,
				'n'       => 0,
				'stuck'   => 0,
				'big'     => array(),
				'shut'    => array(),
				'seen'    => array(),
				'later'   => array(),
				'upg'     => array(),
				'dropped' => array(),
				'links'   => array(),
			),
			$st['cur']
		);
		if ( null === $cur['stack'] || empty( $cur['v'] ) ) {
			// A walk begun by an older version (other tops) starts again from the beginning.
			$cur['v']       = 2;
			$cur['n']       = 0;
			$cur['big']     = array();
			$cur['shut']    = array();
			$cur['seen']    = array();
			$cur['later']   = array();
			$cur['upg']     = array();
			$cur['dropped'] = array();
			$cur['links']   = array();
			unset( $cur['shut_more'], $cur['cl'], $cur['many'], $cur['many_over'], $cur['mk'], $cur['sets_done'], $cur['lean'], $cur['xp'], $cur['pj'] );
			$cur['main']  = 1;
			$cur['stack'] = array( array( trailingslashit( self::root() ), 0, 'main' ) );
			foreach ( $tops as $top_dir ) {
				if ( ! self::excluded( untrailingslashit( self::rel( $top_dir ) ) ) ) {
					// One left out of the scan (Settings) is not walked, as any other folder left out is not (a link
					// to it is followed, see $own).
					$cur['stack'][] = array( $top_dir, 0, '' );
				}
			}
			$home = self::home_dir();
			if ( '' !== $home ) {
				// WordPress in a folder below the site's home folder: the settings files there apply to it too.
				$cur['stack'][] = array( trailingslashit( $home ), 0, 'set1' );
			}
		}
		$clean = isset( $st['clean'] ) && is_array( $st['clean'] ) ? $st['clean'] : array();
		$max   = self::max_bytes();
		$lists = array(); // The folders on the way down, read once in this step.
		$moved = 0;       // Entries handled in this step.
		while ( $cur['stack'] ) {
			$top  = count( $cur['stack'] ) - 1;
			$dir  = $cur['stack'][ $top ][0];
			$pos  = (int) $cur['stack'][ $top ][1];
			$mode = isset( $cur['stack'][ $top ][2] ) ? (string) $cur['stack'][ $top ][2] : '';
			$main = 'main' === $mode;
			// 'set': only the server settings files, in this folder and the ones below it (wp-admin, wp-includes,
			// whose PHP files the core checks compare). 'set1': only those in this folder.
			$sets = 'set' === $mode || 'set1' === $mode;
			// 1: reached by way of a link; 2: and remembered as gone through (see seen_add()).
			$linked = isset( $cur['stack'][ $top ][3] ) ? (int) $cur['stack'][ $top ][3] : 0;
			// Reached through a link for the files left out of the scan in their own place only (see left_under()):
			// the link's path and that place, from the main folder, both with a slash. With a third part, for all the
			// others only: the link was followed for those first, and that place's own walk then had to leave it out
			// (see later_links()). Remembered apart (see walked()).
			$part   = isset( $cur['stack'][ $top ]['p'] ) ? (array) $cur['stack'][ $top ]['p'] : array();
			$inv    = ! empty( $part[2] );
			$seen   = $part ? $mode . ( $inv ? 'q' : 'p' ) : $mode;
			$shut   = false;
			// Files here are uploads (see carry()).
			$upath  = isset( $cur['stack'][ $top ]['u'] ) ? (string) $cur['stack'][ $top ]['u'] : $uploads;
			if ( ! isset( $lists[ $dir ] ) ) {
				$here = 1 === $linked ? self::real_dir( $dir ) : '';
				$vis  = untrailingslashit( self::rel( $dir ) ); // The path it is walked under.
				if ( '' !== $here && self::walked( $cur, $here, $seen, $vis ) ) {
					// Already gone through by way of another link (one to a folder further down came first).
					array_pop( $cur['stack'] );
					continue;
				}
				$lists[ $dir ] = self::list_dir( $dir );
				if ( null === $lists[ $dir ] ) {
					// A folder the scan cannot open is named, and the walk goes on.
					$lists[ $dir ] = array();
					$shut          = true;
					self::folder_unread( $st, $cur, 'malware', $dir );
				} elseif ( '' !== $here ) {
					if ( '' === $mode && self::covers( $cur, 'set|' . $here, $vis ) ) {
						// Its settings files were read already, by way of a link in wp-admin or wp-includes.
						$cur['stack'][ $top ][4] = 1;
					} elseif ( '' === $mode && 0 !== strpos( $dir, $uploads ) && self::core_sets_read( $cur, $here, $site_dir ) ) {
						// Or in their own place there, all but those left out of the scan there (Settings): its path,
						// to know which.
						$cur['stack'][ $top ][4] = untrailingslashit( substr( $here, strlen( $site_dir ) ) );
					}
					// Gone through before under a path that left out some of what this one reads: what was read
					// then is not read again (see read_by()). With where the folder is read in its own place, to
					// know what such a walk for the files left out there read.
					$before = self::read_before( $cur, $here, array( '', 'set', 'p', 'q', 'setp', 'setq' ) );
					if ( $before ) {
						$cur['stack'][ $top ]['c'] = $before;
						$cur['stack'][ $top ]['j'] = self::judged_by( $cur, $here, $before );
						$at                        = $part ? null : $own( $here, false, $dir, $mode );
						if ( null !== $at ) {
							$cur['stack'][ $top ]['o'] = $at;
						}
					}
					// Through such a link (see $part), the path in their own place it takes the files by.
					self::seen_add( $cur, $here, $seen, $vis, $part ? untrailingslashit( $part[1] . substr( $dir, strlen( $part[0] ) ) ) : null );
					$cur['stack'][ $top ][3] = 2;
				} elseif ( 0 === $linked && 0 === $pos && ! $part && ! empty( $cur['seen'] ) ) {
					// Walked in its own place after a link led a walk through it, under another path: what was read
					// then is not read again (see read_by()).
					$before = self::read_before( $cur, self::real_dir( $dir ), array( '', 'set', 'p', 'q', 'setp', 'setq' ) );
					if ( $before ) {
						$cur['stack'][ $top ]['c'] = $before;
						$cur['stack'][ $top ]['j'] = self::judged_by( $cur, self::real_dir( $dir ), $before );
						$cur['stack'][ $top ]['o'] = $vis;
					}
				}
			}
			$list = $lists[ $dir ];
			// Its settings files were read already (see above): 1, or the path they were read under.
			$sets_done = empty( $cur['stack'][ $top ][4] ) ? false : $cur['stack'][ $top ][4];
			$down = false;
			for ( $i = $pos; $i < count( $list ); $i++ ) {
				if ( microtime( true ) >= $until || ! DoctorX_Hardening_Scan::memory_ok() ) {
					$cur['stack'][ $top ][1] = $i;
					$cur['stuck']            = $moved ? 0 : (int) $cur['stuck'] + 1;
					if ( $cur['stuck'] >= 3 ) {
						// Three steps in a row moved nothing: listing this folder alone takes the whole step or
						// the memory. It is left out and named in the note, so the scan never stalls on it.
						$cur['big'][] = self::rel( rtrim( $dir, '/' ) );
						$cur['stuck'] = 0;
						array_pop( $cur['stack'] );
						if ( ! $part || $inv ) {
							// Not a link followed for the files left out of the scan in their own place only: that
							// place has a walk of its own, which may still read it all.
							self::dropped( $cur, $dir, $i > 0 ? (string) $list[ $i ] : '', $ctx );
						}
					}
					$st['cur'] = $cur;
					return false;
				}
				++$moved;
				$name = $list[ $i ];
				if ( '.' === $name || '..' === $name ) {
					continue;
				}
				$path = $dir . $name;
				$rel  = self::rel( $path );
				if ( self::excluded( $rel ) ) {
					continue;
				}
				// Through such a link (see $part) only what is left out of the scan in its own place is read here (or,
				// with $inv, only the rest).
				$at    = $part ? $part[1] . substr( $path, strlen( $part[0] ) ) : '';
				$out   = '' !== $at && self::excluded( $at );
				$there = $part && ( $inv ? $out : ! $out );
				if ( is_dir( $path ) ) {
					$real = self::real_dir( $path );
					$link = is_link( $path );
					$kid  = in_array( $real, $real_tops, true );
					if ( 'set1' === $mode || in_array( $path . '/', $tops, true ) || ( $kid && ! $link && ( ! $linked || $inv ) ) ) {
						// wp-content and the uploads folder are walked on their own. Met through a link that leads to a
						// folder that holds one, it is taken as a link to it (see follow()).
						continue;
					}
					if ( $there && ( $inv || ( ! $link && ! self::left_under( $at, $rel ) ) ) ) {
						// Read in its own place, or already through this link.
						continue;
					}
					$sub = $sets ? 'set' : '';
					if ( $main && ! self::main_folder_walked( $name, $outside ) ) {
						if ( ! in_array( $name, array( 'wp-admin', 'wp-includes' ), true ) ) {
							continue;
						}
						$sub = 'set';
					}
					if ( '' === $sub && isset( $clean[ $rel ] ) && array( '*' ) !== $clean[ $rel ] ) {
						// A package that matched its published checksums: only the files that did not, and its
						// settings files, are read.
						$ones = array_values( (array) $clean[ $rel ] );
						$k0   = isset( $cur['cl'][0], $cur['cl'][1] ) && $rel === $cur['cl'][0] ? (int) $cur['cl'][1] : 0;
						for ( $k = $k0; $k < count( $ones ); $k++ ) {
							if ( $k > $k0 && ( microtime( true ) >= $until || ! DoctorX_Hardening_Scan::memory_ok() ) ) {
								// The next step comes back to this package, at this file.
								$cur['stack'][ $top ][1] = $i;
								$cur['cl']               = array( $rel, $k );
								$cur['stuck']            = 0;
								$st['cur']               = $cur;
								return false;
							}
							++$cur['n'];
							self::read_one( $st, $path . '/' . $ones[ $k ], $uploads, $max );
						}
						unset( $cur['cl'] );
						continue;
					}
					$up   = '';
					$full = false;
					$only = '';
					$as   = $link || ( $kid && ! $part );
					if ( $link && ! $there && 0 === strpos( $path, $upath ) && self::under( $real, $real_tops ) && ! self::under( $real, array( $real_up ) ) ) {
						// Named whether the walk goes through it or not (one met through a link followed for the files
						// left out of the scan in their own place only, see $there, from that place).
						self::link_content( $st, $cur, $path, $real );
					}
					$nl = count( $cur['later'] );
					// A link met in a walk for the files left out of the scan only leads to a folder walked the same way,
					// unless the link's own place is left out (see below): such walks are remembered apart, and it is
					// their memory that must have room.
					$go = $as ? self::follow( $cur, $dir, $path, $sub, $real_tops, $up, $full, $own, $only, $part && ! $out && ! $inv ) : ! self::walked( $cur, $real, $sub, $rel );
					if ( count( $cur['later'] ) > $nl && isset( $cur['stack'][ $top ]['g'] ) ) {
						// Kept for later (see later_links()): where its PHP files in the uploads folder are counted.
						$cur['later'][ $nl ]['g'] = $cur['stack'][ $top ]['g'];
						if ( isset( $cur['stack'][ $top ]['u'] ) ) {
							$cur['later'][ $nl ]['u'] = $cur['stack'][ $top ]['u'];
						}
					}
					if ( ! $go ) {
						if ( $there && ! $full ) {
							// Named from its own place, if at all. Not one this walk could not remember: its own place
							// may well have gone through it.
							continue;
						}
						if ( '' !== $up && ! ( $core_walk && ( 0 === strpos( $path, $core_dirs[0] ) || 0 === strpos( $path, $core_dirs[1] ) ) ) ) {
							// One in wp-admin or wp-includes is named by the unknown-files check when it runs.
							self::link_up( $st, $cur, 'malware', $path, $up, 0 === strpos( $path, $upath ) );
						} elseif ( $full ) {
							self::link_many( $st, $cur, 'malware', $path );
						}
						continue;
					}
					$next = array( $path . '/', 0, $sub, $as || $linked ? 1 : 0 );
					if ( '' !== $only ) {
						$next['p'] = array( $path . '/', $only );
					} elseif ( $part && ! $out && ! ( $inv && ( $link || ! self::left_under( $at, $rel ) ) ) ) {
						// Through a link for all the others only ($inv), a folder in it where nothing is left out of the
						// scan in its own place is read in full: it is walked so, and remembered so (see walked()).
						$next['p'] = $part;
					}
					$next = self::carry( $next, $cur['stack'][ $top ], $path, $real, $as, $ctx );
					$cur['stack'][ $top ][1] = $i + 1;
					$cur['stack'][]          = $next;
					$down                    = true;
					break;
				}
				if ( $there || ( $main && isset( $core_files[ $name ] ) ) || ( $sets ? ! self::is_settings( $name ) : false !== $sets_done && self::is_settings( $name ) && ( 1 === $sets_done || ! self::excluded( $sets_done . '/' . $name ) ) ) ) {
					continue;
				}
				if ( isset( $cur['stack'][ $top ]['c'] ) ) {
					// Is it left out of the scan in its own place? A settings file read here when its settings files
					// were read in their own place already is one left out there (see $sets_done).
					if ( ! $part ) {
						$out = isset( $cur['stack'][ $top ]['o'] ) ? self::excluded( $cur['stack'][ $top ]['o'] . '/' . $name ) : ( false !== $sets_done && 1 !== $sets_done && self::is_settings( $name ) ? true : null );
					}
					if ( self::read_by( $cur['stack'][ $top ]['c'], $name, $out, isset( $cur['stack'][ $top ]['j'] ) ? (array) $cur['stack'][ $top ]['j'] : array() ) ) {
						continue;
					}
				}
				++$cur['n'];
				self::read_one( $st, $path, $upath, $max, self::up_group( $cur['stack'][ $top ], $path, $upath ), $cur['upg'] );
			}
			if ( ! $down ) {
				array_pop( $cur['stack'] );
				unset( $lists[ $dir ] );
				if ( 'set' === $mode && ! $linked && in_array( $dir, $core_dirs, true ) ) {
					// Its settings files are read, in their own place (see core_sets_read()).
					$cur['sets_done'][ $dir ] = 1;
				}
				if ( $shut && ( ! $part || $inv ) ) {
					self::dropped( $cur, $dir, '', $ctx );
				}
			}
		}
		foreach ( $cur['upg'] as $at => $g ) {
			if ( '' !== (string) $at && ! empty( $g[0] ) && $g[1] > 0 ) {
				self::up_more( $st, (string) $at, $g );
			}
		}
		if ( ! empty( $cur['upg'][''][1] ) ) {
			self::up_over( $st, self::rel( untrailingslashit( $uploads ) ), $cur['upg'][''] );
		}
		$st['files'] = (int) $cur['n'];
		$text        = empty( $cur['main'] )
			/* translators: %d: number of files */
			? sprintf( _n( '%d file looked at under wp-content.', '%d files looked at under wp-content.', (int) $cur['n'], 'doctorx-hardening' ), (int) $cur['n'] )
			: ( $outside
			/* translators: %d: number of files */
			? sprintf( _n( '%d file looked at in wp-content, the main folder and the folders outside WordPress.', '%d files looked at in wp-content, the main folder and the folders outside WordPress.', (int) $cur['n'], 'doctorx-hardening' ), (int) $cur['n'] )
			/* translators: %d: number of files */
			: sprintf( _n( '%d file looked at in wp-content and the main folder.', '%d files looked at in wp-content and the main folder.', (int) $cur['n'], 'doctorx-hardening' ), (int) $cur['n'] ) );
		if ( $st['skipped'] ) {
			/* translators: 1: number of files, 2: size */
			$text .= ' ' . sprintf( _n( '%1$d file larger than %2$s was not read.', '%1$d files larger than %2$s were not read.', (int) $st['skipped'], 'doctorx-hardening' ), (int) $st['skipped'], size_format( $max ) );
		}
		if ( $cur['big'] ) {
			/* translators: %s: folder names */
			$text .= ' ' . sprintf( __( 'Not read in full, too many files to list in one step: %s.', 'doctorx-hardening' ), implode( ', ', $cur['big'] ) );
		}
		self::note( $st, 'malware', 'checked', $text . self::shut_note( $cur ) );
		return true;
	}

	/**
	 * A folder as the disk names it (links and ".." resolved), with a slash; as given when it cannot be resolved.
	 *
	 * @param string $dir The folder.
	 * @return string
	 */
	public static function real_dir( $dir ) {
		$real = realpath( $dir );
		return trailingslashit( wp_normalize_path( false === $real ? $dir : $real ) );
	}

	/**
	 * May a walk go into a linked folder? PHP and the web server go through links, so the files in one are checked
	 * like any other, but each folder only once: not one a walk of its own covers (see $own), not one already gone
	 * through by way of a link in the same way (see seen_add()), and not the site's main folder or one that holds it,
	 * or a folder outside the site that holds the folder the link is in (a loop, the site again, or the whole disk),
	 * wherever the link is (also in a folder outside the site that another link leads to). Such a link up that leads
	 * out of the site is told in $up, so it can be named: what is in that folder can be opened through it, and the
	 * scan does not go there. Once MAX_SEEN folders are remembered no new link is followed (told in $full, so it can
	 * be named): without that memory, links that lead round in a circle, or many layers of links, would make the walk
	 * endless. Nor, once MAX_SEEN further paths are, is one to a folder gone through already under another path.
	 * Walks for the files left out of the scan only have a memory of their own (see seen_add()).
	 *
	 * @param array         $cur  The walk's state: its 'seen' list is kept from step to step.
	 * @param string        $dir  The folder the link is in, with a slash.
	 * @param string        $path The link.
	 * @param string        $mode How the folder will be walked.
	 * @param string[]      $tops Folders walked on their own, as the disk names them, with a slash.
	 * @param string        $up   Set to the folder it leads to, as the disk names it, for a link up out of the site.
	 * @param bool          $full Set to true for a link not followed because the walk's memory is full.
	 * @param callable|null $own  Does the check go through a folder on its own ($tops, what is in them, or a folder of
	 *                            the main folder)? Given the folder, as the disk names it with a slash, whether it
	 *                            holds the folder the link is in, $dir and $mode: the folder's path as its own walk
	 *                            reaches it, from the main folder without a slash, or null. Null: it goes through none
	 *                            besides $tops (and what is in them). A link not followed for that is kept in the
	 *                            walk's 'later' list (at most MAX_LATER), see later_links(). One to a folder in a
	 *                            folder the walk had to leave out, in the part it had not reached (see left_out()), is
	 *                            followed at once, wherever it is.
	 * @param string|null   $only Set to the folder it leads to, from the main folder with a slash, for a link followed
	 *                            for the files left out of the scan in that folder's own place only (see left_under()).
	 *                            Null: never so. The unknown-files check gives it already set for such a link (see
	 *                            own_at()).
	 * @param bool          $keep Is the link in a walk for the files left out of the scan in their own place only, that
	 *                            the folder it leads to is walked as too when $only is not set? It is then remembered
	 *                            among those walks (see seen_add()), so their memory is the one that must have room.
	 * @return bool
	 */
	private static function follow( array &$cur, $dir, $path, $mode, array $tops, &$up, &$full, $own, &$only = null, $keep = false ) {
		$real = self::real_dir( $path );
		if ( self::walked( $cur, $real, $mode, untrailingslashit( self::rel( $path ) ) ) ) {
			return false;
		}
		$site  = self::real_dir( self::root() );
		$in    = 0 === strpos( $real, $site ) && $real !== $site; // Inside the site, not its main folder.
		$holds = 0 === strpos( self::real_dir( $dir ), $real );
		if ( ( $holds && ! $in ) || 0 === strpos( $site, $real ) ) {
			// Also one to the site's main folder, or a folder that holds it, from a folder outside the site that a
			// link leads to: the walk would go through the whole site again, under another name.
			if ( ! $in && 0 !== strpos( $real, $site ) ) {
				$up = $real;
			}
			return false;
		}
		if ( isset( $cur['dropped'][ $real ] ) ) {
			// A folder the walk had to leave out: it would only be left out again (it is named already).
			return false;
		}
		// A folder in one the walk had to leave out, in the part it had not reached: the link is the only way left to
		// its files.
		if ( ! self::left_out( $cur, $real, $tops ) ) {
			if ( null === $own ) {
				if ( self::under( $real, $tops ) ) {
					return false;
				}
			} else {
				$at = call_user_func( $own, $real, $holds, $dir, $mode );
				if ( null !== $at ) {
					// A path in it left out of the scan (Settings): that folder's own walk does not read it, and the
					// link's path is not left out, so what is left out there is read through the link (and only that).
					$part = null !== $only && self::left_under( $at, self::rel( $path ) );
					if ( count( $cur['later'] ) < self::MAX_LATER ) {
						// Kept: if that walk has to leave the folder out (too many files to list, or one it cannot
						// open), the link leads there. Past MAX_LATER it is not kept: such a folder is named all the
						// same.
						$cur['later'][] = $part ? array( $path, $real, $mode, $at . '/' ) : array( $path, $real, $mode );
					}
					if ( ! $part ) {
						return false;
					}
					$only = $at . '/';
				}
			}
		}
		$lean = ( null !== $only && '' !== $only ) || $keep;
		if ( $lean && self::walked( $cur, $real, $mode . 'p', untrailingslashit( self::rel( $path ) ) ) ) {
			// Gone through already in the way it would be now (the walk would leave it at once): no need to name it.
			return false;
		}
		if ( isset( $cur['seen'][ ( $lean ? $mode . 'p' : $mode ) . '|' . $real ] ) ? self::paths_full( $cur, $lean ) : self::seen_full( $cur, $lean ) ) {
			$full = true;
			return false;
		}
		return true;
	}

	/**
	 * Is a folder one of the given ones, or inside one?
	 *
	 * @param string   $real The folder as the disk names it, with a slash.
	 * @param string[] $tops Folders as the disk names them, with a slash.
	 * @return bool
	 */
	private static function under( $real, array $tops ) {
		foreach ( $tops as $one ) {
			if ( 0 === strpos( $real, $one ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Was a folder already gone through, by way of a link, in the same way, and under a path that left out no file
	 * this one reads (see covers())? Only a folder whose list was read is remembered (see seen_add()), so one the scan
	 * could not open, or left out, is still walked from another path.
	 *
	 * @param array       $cur  The walk's state, with its 'seen' list.
	 * @param string      $real The folder as the disk names it, with a slash.
	 * @param string      $mode How it would be walked.
	 * @param string|null $rel  The path it would be walked under, from the main folder (a full path for a folder
	 *                          outside it), without a slash at the end. Null: any.
	 * @return bool
	 */
	private static function walked( array $cur, $real, $mode, $rel = null ) {
		if ( empty( $cur['seen'] ) ) {
			return false;
		}
		// A folder gone through in full ('') covers a walk of its settings files only ('set'). Either covers a walk
		// of the same kind for the files left out of the scan in their own place only ('p', 'setp', see left_under()),
		// and one for all the others ('q', 'setq', see later_links()). Those two together cover a walk in full.
		$last = substr( $mode, -1 );
		if ( self::covers( $cur, $mode . '|' . $real, $rel ) || ( 'set' === $mode && self::walked( $cur, $real, '', $rel ) ) ) {
			return true;
		}
		if ( 'core' === $mode && self::covers( $cur, 'corep|' . $real, $rel ) ) {
			// The unknown-files check goes through such a folder only for the files left out of the scan there,
			// whichever way it comes to it (see own_at()).
			return true;
		}
		if ( 'p' === $last || 'q' === $last ) {
			return self::walked( $cur, $real, substr( $mode, 0, -1 ), $rel );
		}
		return ( '' === $mode || 'set' === $mode ) && self::covers( $cur, $mode . 'p|' . $real, $rel ) && self::covers( $cur, $mode . 'q|' . $real, $rel );
	}

	/**
	 * Did the walks a folder was gone through by (in one way, see seen_add()) read every file a walk under another
	 * path would? What a walk leaves out of the scan (Settings) depends on the path it reaches a file by: one under
	 * which nothing could be left out that the other path does not leave out too (see left_under()) read them all. So
	 * did one whose path the other path begins with: that path leads round in a circle, back to the same folder.
	 *
	 * @param array       $cur The walk's state, with its 'seen' list.
	 * @param string      $key The way and the folder, as seen_add() keeps them.
	 * @param string|null $rel The other path, from the main folder without a slash at the end. Null: any.
	 * @return bool
	 */
	private static function covers( array $cur, $key, $rel ) {
		if ( ! isset( $cur['seen'][ $key ] ) ) {
			return false;
		}
		if ( ! is_array( $cur['seen'][ $key ] ) || null === $rel ) {
			return true;
		}
		foreach ( $cur['seen'][ $key ] as $one ) {
			$one = (string) $one;
			if ( 0 === strpos( $rel . '/', $one . '/' ) || ! self::left_under( $one, $rel ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The walks a folder was gone through by, in each way, that did not read every file a walk under another path
	 * reads (see covers()): what they read is not read again (see read_by()). Kept with the folder's walk, as it was
	 * when the folder's list was read.
	 *
	 * @param array  $cur   The walk's state, with its 'seen' list.
	 * @param string $real  The folder as the disk names it, with a slash.
	 * @param array  $modes The ways to look at.
	 * @return array<string,int|string[]> For each way: 1 (under any path) or the paths.
	 */
	private static function read_before( array $cur, $real, array $modes ) {
		$out = array();
		foreach ( $modes as $mode ) {
			if ( isset( $cur['seen'][ $mode . '|' . $real ] ) ) {
				$out[ $mode ] = $cur['seen'][ $mode . '|' . $real ];
			}
		}
		return $out;
	}

	/**
	 * Was a file read by an earlier walk of its folder, under another path (see read_before())? Each walk read what it
	 * did not leave out of the scan under its path, of the files it reads: only the server settings files ('set'),
	 * only those left out of the scan in their own place ('p') or only the others ('q').
	 *
	 * @param array     $before The earlier walks (see read_before()).
	 * @param string    $name   The file's name.
	 * @param bool|null $out    Is it left out of the scan in its own place? Null: not known (a walk that reads only
	 *                          those, or only the others, is then not taken to have read it).
	 * @param array     $judged For such a walk, the path in their own place it took the files by, for each path it
	 *                          was walked under (see judged_by()): used before $out, as it is the one that walk went by.
	 * @return bool
	 */
	private static function read_by( array $before, $name, $out, array $judged = array() ) {
		foreach ( $before as $mode => $paths ) {
			$mode = (string) $mode;
			$last = substr( $mode, -1 );
			if ( 0 === strpos( $mode, 'set' ) && ! self::is_settings( $name ) ) {
				continue;
			}
			// A record of 1 can have been a list of paths before (see seen_add()): the walks under those paths read by
			// their own path in their own place, which the last one does not always share, so each is looked at.
			$ways = is_array( $paths ) ? $paths : array( '' );
			if ( ! is_array( $paths ) && isset( $judged[ $mode ] ) ) {
				$ways = array_unique( array_merge( $ways, array_map( 'strval', array_keys( (array) $judged[ $mode ] ) ) ) );
			}
			foreach ( $ways as $one ) {
				$one = (string) $one;
				if ( 'p' === $last || 'q' === $last ) {
					$own = isset( $judged[ $mode ][ $one ] ) ? self::excluded( $judged[ $mode ][ $one ] . '/' . $name ) : $out;
					if ( null === $own || ( 'p' === $last ) !== $own ) {
						continue;
					}
				}
				if ( '' === $one || ! self::excluded( $one . '/' . $name ) ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * For the earlier walks of a folder for the files left out of the scan in their own place only, or for the others
	 * only (see read_before()): the path in their own place each took the files by, for each path it was walked
	 * under ('' for one under which nothing is left out). A link met in such a walk is gone through by its own path
	 * there, which is not always the folder's own (see seen_add()).
	 *
	 * @param array  $cur    The walk's state.
	 * @param string $real   The folder as the disk names it, with a slash.
	 * @param array  $before The earlier walks (see read_before()).
	 * @return array<string,string[]> For each such way that has them: the paths, by the path it was walked under.
	 */
	private static function judged_by( array $cur, $real, array $before ) {
		$out = array();
		foreach ( array_keys( $before ) as $mode ) {
			if ( isset( $cur['pj'][ $mode . '|' . $real ] ) ) {
				$out[ $mode ] = $cur['pj'][ $mode . '|' . $real ];
			}
		}
		return $out;
	}

	/**
	 * A folder the malware walk had to leave out (too many files to list, or one it cannot open): the links not
	 * followed because a walk of its own would reach their folder (see follow()), and that lead to a folder in the
	 * part of it that walk had not reached, are walked now. One followed for the files left out of the scan there only
	 * (see left_under()) is walked for all the others. One that leads to that folder itself is dropped: it would only
	 * be left out again. So is one to a folder in the part it had read. One to a folder in a folder of $tops in it is
	 * kept: that folder has a walk of its own.
	 *
	 * @param array  $cur  The walk's state.
	 * @param string $real The folder left out, as the disk names it, with a slash.
	 * @param string $from The first name in it the walk had not reached, as scandir() sorts them ('' for none).
	 * @param array  $ctx  The walk's tops and uploads folder, and that folder as the disk names it (see carry()).
	 */
	private static function later_links( array &$cur, $real, $from, array $ctx ) {
		if ( empty( $cur['later'] ) ) {
			return;
		}
		foreach ( $cur['later'] as $k => $one ) {
			if ( 0 !== strpos( $one[1], $real ) ) {
				continue;
			}
			if ( $one[1] !== $real ) {
				$first = (string) strstr( substr( $one[1], strlen( $real ) ), '/', true );
				if ( '' === $from || strcoll( $first, $from ) >= 0 ) {
					foreach ( $ctx[0] as $top ) {
						if ( strlen( $top ) > strlen( $real ) && 0 === strpos( $one[1], $top ) ) {
							continue 2;
						}
					}
					$next = array( trailingslashit( $one[0] ), 0, $one[2], 1 );
					if ( isset( $one[3] ) ) {
						$next['p'] = array( trailingslashit( $one[0] ), (string) $one[3], 1 );
					}
					$cur['stack'][] = self::carry( $next, $one, $one[0], $one[1], true, $ctx );
				}
			}
			unset( $cur['later'][ $k ] );
		}
		$cur['later'] = array_values( $cur['later'] );
	}

	/**
	 * A folder the malware walk had to leave out (too many files to list in one step, or one it cannot open): kept
	 * with the first name in it the walk had not reached (at most MAX_LATER of them), so a link to a folder in the
	 * part it had not reached, found later, is followed at once (see follow() and left_out()), and its settings files
	 * there are not taken as read (see core_sets_read()). The links kept until now are walked (see later_links()).
	 *
	 * @param array  $cur  The walk's state.
	 * @param string $dir  The folder left out, with a slash.
	 * @param string $from The first name in it the walk had not reached, as scandir() sorts them ('' for none).
	 * @param array  $ctx  The walk's tops and uploads folder, and that folder as the disk names it (see carry()).
	 */
	private static function dropped( array &$cur, $dir, $from, array $ctx ) {
		$real = self::real_dir( $dir );
		if ( ! isset( $cur['dropped'][ $real ] ) && count( $cur['dropped'] ) < self::MAX_LATER ) {
			$cur['dropped'][ $real ] = (string) $from;
		}
		self::later_links( $cur, $real, (string) $from, $ctx );
	}

	/**
	 * Is a folder in one the malware walk had to leave out (see dropped()), in the part it had not reached? The walk
	 * went through the names in that folder in the order scandir() gives (strcoll()), so a folder in it under a name
	 * before the first one not reached was read. Not one in a folder of $tops deeper than the folder left out: that
	 * folder's own walk reads it.
	 *
	 * @param array    $cur  The walk's state.
	 * @param string   $real The folder as the disk names it, with a slash.
	 * @param string[] $tops Folders walked on their own, as the disk names them, with a slash.
	 * @return bool
	 */
	private static function left_out( array $cur, $real, array $tops ) {
		if ( empty( $cur['dropped'] ) ) {
			return false;
		}
		foreach ( $cur['dropped'] as $one => $from ) {
			$one = (string) $one;
			if ( 0 !== strpos( $real, $one ) ) {
				continue;
			}
			if ( $real === $one ) {
				return true;
			}
			$first = (string) strstr( substr( $real, strlen( $one ) ), '/', true );
			if ( '' !== (string) $from && strcoll( $first, (string) $from ) < 0 ) {
				continue;
			}
			foreach ( $tops as $top ) {
				if ( strlen( $top ) > strlen( $one ) && 0 === strpos( $real, $top ) ) {
					continue 2;
				}
			}
			return true;
		}
		return false;
	}

	/**
	 * What a folder the malware walk goes into takes from the one it is in: where the PHP files in the uploads folder
	 * are counted ('g', see up_group()), and, for the uploads folder or a folder in it reached through a link from
	 * another place, the path under which the files are taken as uploads ('u'): the web server shows them in the
	 * uploads folder all the same.
	 *
	 * @param array  $next  The new entry.
	 * @param array  $entry The entry of the folder it is in (or the link kept for later, see later_links()).
	 * @param string $path  The folder (the link, for a link).
	 * @param string $real  The folder as the disk names it, with a slash.
	 * @param bool   $link  Is it reached as a link?
	 * @param array  $ctx   The walk's tops and uploads folder, and that folder as the disk names it.
	 * @return array The new entry.
	 */
	private static function carry( array $next, array $entry, $path, $real, $link, array $ctx ) {
		if ( isset( $entry['g'] ) ) {
			$next['g'] = $entry['g'];
			if ( isset( $entry['u'] ) ) {
				$next['u'] = $entry['u'];
			}
		} elseif ( $link && ( 0 === strpos( $path, $ctx[1] ) || 0 === strpos( $real, $ctx[2] ) ) ) {
			// The PHP files through a link in the uploads folder, or to it, are counted at the link (see up_named()).
			$next['g'] = self::rel( $path );
			if ( 0 !== strpos( $path, $ctx[1] ) ) {
				$next['u'] = trailingslashit( $path );
			}
		}
		return $next;
	}

	/**
	 * Is a path inside a folder (not the folder itself) left out of the scan, or could one be (Settings: paths to
	 * leave out, * for any text)? Then the walk of that folder's own place does not read all of it, and a link to it
	 * is followed for what is left out there (see follow()). A pattern that begins with * matches a path through the
	 * link the same way, unless its first fixed text could take in a part of the folder's own path. So does one that
	 * begins with fixed text and then a *, when both paths begin with that text (such as wp-content/*.log, for a link
	 * in wp-content to a folder in wp-content): it is taken from there in the same way.
	 *
	 * @param string      $rel The folder, from the main folder (a full path for a folder outside it), without a slash at the end.
	 * @param string|null $via The link's path, or the path the walk reaches the folder by, from the main folder in the
	 *                         same way. Null: not known.
	 * @return bool
	 */
	private static function left_under( $rel, $via = null ) {
		$dir = $rel . '/';
		foreach ( self::leave_pats() as $forms ) {
			foreach ( $forms as $p ) {
				$r = $rel;
				// The part before the first * ? or [ (in excluded() a * stands for a slash too).
				$lit = (string) preg_replace( '/[*?\[].*$/s', '', $p );
				if ( '' !== $lit ) {
					if ( 0 === strpos( $lit, $dir ) ) {
						return true;
					}
					if ( $lit === $p || 0 !== strpos( $dir, $lit ) ) {
						continue;
					}
					if ( null === $via || 0 !== strpos( $via . '/', $lit ) || '*' !== $p[ strlen( $lit ) ] ) {
						return true;
					}
					// Such as wp-content/*.log or wp-content/plugins/*/cache, with the link in wp-content (or in its
					// plugins folder) too: the fixed text matches both paths alike, and what follows it is taken as a
					// pattern that begins with *, from there.
					$p = substr( $p, strlen( $lit ) );
					$r = (string) substr( $rel, strlen( $lit ) );
				}
				if ( 1 === preg_match( '#\A\*++[^*?\[/]++\z#', $p ) ) {
					// Such as *.log: it matches a file's name the same way in any folder, through a link or not.
					continue;
				}
				// Such as */node_modules: the * takes in the folder's own path and the link's alike, unless the fixed
				// text after it is in the folder's own path, or can begin there.
				$fix = (string) preg_replace( '/[*?\[].*$/s', '', ltrim( $p, '*' ) );
				if ( '' === $fix || false !== strpos( $r, $fix ) ) {
					return true;
				}
				for ( $k = 1; $k < strlen( $fix ); $k++ ) {
					if ( '/' === $fix[ $k ] && substr( $r, -$k ) === substr( $fix, 0, $k ) ) {
						return true;
					}
				}
			}
		}
		return false;
	}

	/**
	 * Does the main folder's walk read a folder in it? Not when the folder, or one it is in, is left out of the scan
	 * (Settings) or cannot be opened.
	 *
	 * @param string $site The site's main folder as the disk names it, with a slash.
	 * @param string $rel  The folder, from the main folder, without a slash at the end.
	 * @return bool
	 */
	private static function main_reads( $site, $rel ) {
		for ( $one = $rel; '' !== $one && '.' !== $one; $one = dirname( $one ) ) {
			if ( self::excluded( $one ) || ! is_readable( $site . $one ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Did the malware walk already read the settings files of a folder in wp-admin or wp-includes, in their own
	 * place (it goes through both for them)? Not those of a folder in one it had to leave out, in the part it had not
	 * reached (see left_out()).
	 *
	 * @param array  $cur  The walk's state.
	 * @param string $real The folder as the disk names it, with a slash.
	 * @param string $site The site's main folder as the disk names it, with a slash.
	 * @return bool
	 */
	private static function core_sets_read( array $cur, $real, $site ) {
		if ( empty( $cur['sets_done'] ) || 0 !== strpos( $real, $site ) || self::left_out( $cur, $real, array() ) ) {
			return false;
		}
		$rel   = untrailingslashit( substr( $real, strlen( $site ) ) );
		$first = (string) strstr( $rel . '/', '/', true );
		return isset( $cur['sets_done'][ trailingslashit( self::root() ) . $first . '/' ] ) && self::main_reads( $site, $rel );
	}

	/**
	 * Remembers a folder gone through by way of a link (its list was read), as the disk names it, so no other link
	 * leads the walk through it again: links to folders further and further down one tree walk it once, whichever
	 * comes first. With it, the path it was walked under, when a file in it could be left out of the scan (Settings)
	 * under that path and not under another (see left_under()): a link whose path leaves out less is still followed,
	 * for what this walk left out (see covers() and read_by()); its path is then kept too. At most MAX_SEEN folders,
	 * and MAX_SEEN such further paths counted apart, so a second link to a large tree that is already known does not
	 * stop the links to other folders being followed: past either, no new link is followed that would need it (see
	 * follow()). Those walked for the files left out of the scan in their own place only ('p', 'setp', see
	 * left_under()) are counted apart, up to MAX_SEEN more: such a walk can go through a whole large folder for a few
	 * files (as for wp-content/*.log), and must not stop the links to other files being followed.
	 *
	 * @param array       $cur   The walk's state.
	 * @param string      $real  The folder as the disk names it, with a slash.
	 * @param string      $mode  How it was walked.
	 * @param string|null $rel   The path it was walked under, from the main folder (a full path for a folder outside
	 *                           it), without a slash at the end. Null: taken as one under which nothing is left out.
	 * @param string|null $judge For a walk for the files left out of the scan in their own place only, or for the
	 *                           others only: the path in their own place it took them by (see judged_by()).
	 */
	private static function seen_add( array &$cur, $real, $mode, $rel = null, $judge = null ) {
		$key  = $mode . '|' . $real;
		$lean = 'p' === substr( $mode, -1 );
		$all  = null === $rel || ! self::left_under( $rel );
		$kept = null; // The path the walk is remembered under: '' for one under which nothing is left out.
		if ( ! isset( $cur['seen'][ $key ] ) ) {
			if ( ! self::seen_full( $cur, $lean ) ) {
				$cur['seen'][ $key ] = $all ? 1 : array( $rel );
				$kept                = $all ? '' : $rel;
				if ( $lean ) {
					$cur['lean'] = ( isset( $cur['lean'] ) ? (int) $cur['lean'] : 0 ) + 1;
				}
			}
		} elseif ( is_array( $cur['seen'][ $key ] ) && ! in_array( $rel, $cur['seen'][ $key ], true ) ) {
			if ( $all ) {
				$cur['seen'][ $key ] = 1;
				$kept                = '';
			} elseif ( ! self::paths_full( $cur, $lean ) ) {
				$cur['seen'][ $key ][] = $rel;
				$cur['xp'][ (int) $lean ] = ( isset( $cur['xp'][ (int) $lean ] ) ? (int) $cur['xp'][ (int) $lean ] : 0 ) + 1;
				$kept                  = $rel;
			}
		}
		if ( null !== $judge && null !== $kept ) {
			$cur['pj'][ $key ][ $kept ] = $judge;
		}
	}

	/**
	 * Does a walk remember MAX_SEEN folders of a kind already (see seen_add())?
	 *
	 * @param array $cur  The walk's state.
	 * @param bool  $lean Those walked for the files left out of the scan only? Else the others.
	 * @return bool
	 */
	private static function seen_full( array $cur, $lean ) {
		$n = isset( $cur['lean'] ) ? (int) $cur['lean'] : 0;
		return ( $lean ? $n : count( $cur['seen'] ) - $n ) >= self::MAX_SEEN;
	}

	/**
	 * Does a walk remember MAX_SEEN further paths of a kind already: folders gone through again, under a path that
	 * leaves out less (see seen_add())?
	 *
	 * @param array $cur  The walk's state.
	 * @param bool  $lean Those walked for the files left out of the scan only? Else the others.
	 * @return bool
	 */
	private static function paths_full( array $cur, $lean ) {
		return ( isset( $cur['xp'][ (int) $lean ] ) ? (int) $cur['xp'][ (int) $lean ] : 0 ) >= self::MAX_SEEN;
	}

	/**
	 * Names a link that leads up out of the site, to a folder that holds it: everything in that folder can be opened
	 * through the link (from the web when it is in a folder the web server shows), and the scan does not go there.
	 * The first MAX_LINKS in a check are named (see link_named()).
	 *
	 * @param array  $st     The state.
	 * @param array  $cur    The walk's state.
	 * @param string $check  The check.
	 * @param string $path   The link.
	 * @param string $real   The folder it leads to, as the disk names it.
	 * @param bool   $upload Is the link in the uploads folder?
	 */
	private static function link_up( array &$st, array &$cur, $check, $path, $real, $upload ) {
		$rel = self::rel( $path );
		if ( self::excluded( $rel ) || ! self::link_named( $st, $cur, $check, 'up', $rel, 'up:' . $real ) ) {
			return;
		}
		$shown = untrailingslashit( $real );
		/* translators: %s: folder */
		$what = sprintf( __( 'This link leads up to %s, a folder that holds it and the site. Anything in that folder can be opened through the link, but the scan does not go up into it (that could be the whole disk).', 'doctorx-hardening' ), '' === $shown ? '/' : $shown );
		if ( $upload ) {
			$what .= ' ' . __( 'It is in the uploads folder, where the web server shows every file.', 'doctorx-hardening' );
		}
		self::add( $st, $check, $upload ? 'high' : 'medium', $rel, $what, __( 'If you or your host did not make this link, delete the link (not the folder it leads to). If it is needed, look at the files in that folder yourself.', 'doctorx-hardening' ), 'up:' . $real, '', 'up' );
	}

	/**
	 * Names a link in the uploads folder that leads into wp-content (wp-content itself, or a folder in it other than
	 * the uploads folder): the web server shows the files there under the uploads folder too, where a PHP file should
	 * never be. The first MAX_LINKS are named (see link_named()).
	 *
	 * @param array  $st   The state.
	 * @param array  $cur  The walk's state.
	 * @param string $path The link.
	 * @param string $real The folder it leads to, as the disk names it.
	 */
	private static function link_content( array &$st, array &$cur, $path, $real ) {
		$rel = self::rel( $path );
		if ( ! self::link_named( $st, $cur, 'malware', 'in', $rel, 'in:' . $real ) ) {
			return;
		}
		/* translators: %s: folder */
		$what = sprintf( __( 'This link in the uploads folder leads to %s, which is wp-content or a folder in it. The web server shows the files there in the uploads folder too, where a PHP file should never be.', 'doctorx-hardening' ), self::folder_shown( $real ) );
		self::add( $st, 'malware', 'medium', $rel, $what, __( 'If you or your host did not make this link, delete the link (not the folder it leads to).', 'doctorx-hardening' ), 'in:' . $real, '', 'in' );
	}

	/**
	 * Where the malware check's own walk of a folder reaches it (see $own there): in wp-content and the uploads
	 * folder (wherever they are), unless it is left out of the scan (Settings) or in a folder that is, or in one the
	 * scan cannot open, on the way; and in a folder of the main folder that walk takes (see main_folder_walked() and
	 * main_reads()).
	 *
	 * @param string $real  The folder as the disk names it, with a slash.
	 * @param bool   $holds Does it hold the folder the link to it is in?
	 * @param string $from  The folder the link to it is in, with a slash.
	 * @param string $mode  How the folder would be walked through that link.
	 * @param array  $walks The main folder as the disk names it, with a slash; whether files outside WordPress's own
	 *                      folders are scanned; the uploads folder; the folders walked on their own (wp-content and
	 *                      the uploads folder); and those as the disk names them.
	 * @return string|null Its path as that walk reaches it, from the main folder without a slash (a full path for a
	 *                     folder outside the site), or null when no walk of its own reads it.
	 */
	private static function own_at( $real, $holds, $from, $mode, array $walks ) {
		list( $site_dir, $outside, $uploads, $tops, $real_tops ) = $walks;
		$best = -1;
		foreach ( $real_tops as $k => $one ) {
			// The uploads folder in wp-content has a walk of its own: the deeper one reads it.
			if ( 0 === strpos( $real, $one ) && ( $best < 0 || strlen( $one ) > strlen( $real_tops[ $best ] ) ) ) {
				$best = $k;
			}
		}
		if ( $best >= 0 ) {
			if ( self::excluded( untrailingslashit( self::rel( $tops[ $best ] ) ) ) ) {
				// Left out of the scan (Settings): it has no walk of its own.
				return null;
			}
			$sub = substr( $real, strlen( $real_tops[ $best ] ) );
			for ( $one = untrailingslashit( $sub ); '' !== $one && '.' !== $one; $one = dirname( $one ) ) {
				if ( self::excluded( self::rel( $tops[ $best ] . $one ) ) || ! is_readable( $real_tops[ $best ] . $one ) ) {
					return null;
				}
			}
			return untrailingslashit( self::rel( $tops[ $best ] . $sub ) );
		}
		if ( 0 === strpos( $from, $uploads ) || 0 !== strpos( $real, $site_dir ) || $real === $site_dir ) {
			return null;
		}
		$rel   = untrailingslashit( substr( $real, strlen( $site_dir ) ) );
		$first = (string) strstr( $rel . '/', '/', true );
		$core  = in_array( $first, array( 'wp-admin', 'wp-includes' ), true );
		return ( $core ? $holds || 'set' === $mode : self::main_folder_walked( $first, $outside ) ) && self::main_reads( $site_dir, $rel ) ? $rel : null;
	}

	/**
	 * Names a link among WordPress's own files (in wp-admin or wp-includes, or in a folder outside the site that a
	 * link there leads to) that leads to the site's main folder, or a folder the malware check goes through on its own
	 * (see own_at()). The unknown-files check does not go through it, or only for the files left out of the scan
	 * there: every file of the site there would be named as an unknown WordPress file, and fill the list. The first
	 * MAX_LINKS are named (see link_named()).
	 *
	 * @param array  $st   The state.
	 * @param array  $cur  The walk's state.
	 * @param string $path The link.
	 * @param string $real The folder it leads to, as the disk names it.
	 * @param bool   $main Is it the site's main folder?
	 * @param bool   $part Is it gone through for the files left out of the scan there?
	 */
	private static function link_in( array &$st, array &$cur, $path, $real, $main, $part = false ) {
		$rel = self::rel( $path );
		if ( self::excluded( $rel ) || ! self::link_named( $st, $cur, 'core_unknown', 'in', $rel, 'in:' . $real ) ) {
			return;
		}
		$shown = self::folder_shown( $real );
		$what  = $main
			? __( 'This link among WordPress\'s own files leads to the site\'s main folder. WordPress.org does not list it. The scan does not go through it here, as that would go through the whole site again.', 'doctorx-hardening' )
			: ( $part
				/* translators: %s: folder */
				? sprintf( __( 'This link among WordPress\'s own files leads to %s. WordPress.org does not list it. The scan goes through it here only for the files left out of the scan there (Settings): the malware check looks at the others in their own place.', 'doctorx-hardening' ), $shown )
				/* translators: %s: folder */
				: sprintf( __( 'This link among WordPress\'s own files leads to %s. WordPress.org does not list it. The scan does not go through it here: the malware check looks at the files there in their own place.', 'doctorx-hardening' ), $shown ) );
		self::add( $st, 'core_unknown', 'medium', $rel, $what, __( 'If you or your host did not make this link, delete the link (not the folder it leads to).', 'doctorx-hardening' ), 'in:' . $real, '', 'in' );
	}

	/**
	 * Is a link named in an issue of its own? The first MAX_LINKS of one kind in a check are (one named already
	 * counts once); for the others the check's note says more were found (see shut_note()). A folder full of such
	 * links would otherwise fill the list of issues. A link marked as ignored is named (it stays with the ignored
	 * issues) and takes no place among the first ones.
	 *
	 * @param array  $st    The state.
	 * @param array  $cur   The walk's state: its 'links' counts are kept from step to step.
	 * @param string $check The check.
	 * @param string $kind  The issue's kind: 'up', 'in' or 'many'.
	 * @param string $rel   The link, from the main folder.
	 * @param string $sig   What its issue would be now.
	 * @return bool
	 */
	private static function link_named( array $st, array &$cur, $check, $kind, $rel, $sig ) {
		$id = DoctorX_Hardening_Scan::issue_id( $check, $kind, $rel );
		if ( isset( $st['found'][ $id ] ) ) {
			return true;
		}
		if ( null === self::$ign ) {
			self::$ign = DoctorX_Hardening_Scan::ignored();
		}
		if ( isset( self::$ign[ $id ] ) && DoctorX_Hardening_Scan::is_ignored( array( 'id' => $id, 'sig' => $sig ), self::$ign ) ) {
			return true;
		}
		$n = isset( $cur['links'][ $kind ] ) ? (int) $cur['links'][ $kind ] : 0;
		if ( $n < self::MAX_LINKS ) {
			$cur['links'][ $kind ] = $n + 1;
			return true;
		}
		$cur['links'][ $kind . '+' ] = 1;
		return false;
	}

	/**
	 * A folder as the scan shows it: from the site's main folder (as the disk names it, also when WordPress is reached
	 * by way of a link), or the whole path when it is outside the site.
	 *
	 * @param string $real The folder, as the disk names it, with a slash.
	 * @return string
	 */
	private static function folder_shown( $real ) {
		$site = self::real_dir( self::root() );
		return untrailingslashit( 0 === strpos( $real, $site ) ? substr( $real, strlen( $site ) ) : self::rel( $real ) );
	}

	/**
	 * The link (from the main folder) the unknown-files walk reached a folder through, or '' (see via_named()). A
	 * link found through another link counts as the first one.
	 *
	 * @param array  $cur The walk's state.
	 * @param string $dir The folder, from the main folder.
	 * @return string
	 */
	private static function via_link( array $cur, $dir ) {
		if ( empty( $cur['via'] ) ) {
			return '';
		}
		$at = '';
		foreach ( explode( '/', $dir ) as $part ) {
			$at = '' === $at ? $part : $at . '/' . $part;
			if ( isset( $cur['via'][ $at ] ) ) {
				return $at;
			}
		}
		return '';
	}

	/**
	 * Is an unknown file found through a link named? The first VIA_NAMED through each link are, and MAX_NAMED in
	 * all; the others are counted, and named together in one issue at the link when the walk ends (see via_more()),
	 * or, through links where none is named, in one issue for all of them (see via_over()). A link to a folder full
	 * of files (a plugin folder that is itself a link, a folder outside the site), or many such links, would
	 * otherwise fill the list of issues and leave no room for the others. A file marked as ignored is named (it stays
	 * with the ignored issues) and takes no place among the first ones.
	 *
	 * @param array      $cur     The walk's state.
	 * @param string     $via     The link.
	 * @param string     $rel     The file, from the main folder.
	 * @param string     $path    The file.
	 * @param bool       $php     Is it a PHP file?
	 * @param array|null $ignored The ignored issues, read here when null.
	 * @return bool
	 */
	private static function via_named( array &$cur, $via, $rel, $path, $php, &$ignored ) {
		if ( null === $ignored ) {
			$ignored = DoctorX_Hardening_Scan::ignored();
		}
		$id = DoctorX_Hardening_Scan::issue_id( 'core_unknown', '', $rel );
		if ( isset( $ignored[ $id ] ) && DoctorX_Hardening_Scan::is_ignored( array( 'id' => $id, 'sig' => self::fingerprint( $path ) ), $ignored ) ) {
			return true;
		}
		return self::named( $cur['via'], $via, 0, $php, $rel, $path );
	}

	/**
	 * Is a file in one place named in an issue of its own (see via_named() and up_named())? The first VIA_NAMED in
	 * the place are, and MAX_NAMED in all. The others are counted: in their place when a file there is named, or
	 * else together under '' (so at most MAX_NAMED places are kept, each with a file named).
	 *
	 * @param array  $groups The counts by place: files named, PHP files counted, other files counted, the counted
	 *                       files' mark (see count_mark()), and what the place is. Under '': the files named in all,
	 *                       and the files counted where none is named.
	 * @param string $key    The place.
	 * @param int    $kind   What the place is (see up_group()).
	 * @param bool   $php    Is it a PHP file?
	 * @param string $rel    The file, from the main folder.
	 * @param string $path   The file.
	 * @return bool
	 */
	private static function named( array &$groups, $key, $kind, $php, $rel, $path ) {
		$key = (string) $key;
		if ( ! isset( $groups[''] ) ) {
			$groups[''] = array( 0, 0, 0, '', -1 );
		}
		$at = '' !== $key && ! empty( $groups[ $key ][0] ) ? $key : '';
		if ( '' !== $key && $groups[''][0] < self::MAX_NAMED && ( '' === $at || $groups[ $at ][0] < self::VIA_NAMED ) ) {
			++$groups[''][0];
			if ( '' === $at ) {
				$groups[ $key ] = array( 0, 0, 0, '', (int) $kind );
			}
			++$groups[ $key ][0];
			return true;
		}
		++$groups[ $at ][ $php ? 1 : 2 ];
		$groups[ $at ][3] = self::count_mark( (string) $groups[ $at ][3], $rel, $path );
		return false;
	}

	/**
	 * Adds a counted file to the mark of all of them, in any order (see via_named() and up_named()): a counted file
	 * changed, added or taken away changes the mark, and so the issue, so one marked "ignore until it changes" comes
	 * back.
	 *
	 * @param string $mark The mark so far, as hex ('' for none).
	 * @param string $rel  The file, from the main folder.
	 * @param string $path The file.
	 * @return string The new mark, as hex.
	 */
	private static function count_mark( $mark, $rel, $path ) {
		clearstatcache( true, $path );
		$stat = file_exists( $path ) ? stat( $path ) : false;
		$one  = md5( $rel . '|' . ( is_array( $stat ) ? $stat['ino'] . ':' . $stat['size'] . ':' . $stat['mtime'] . ':' . $stat['ctime'] : 'gone' ), true );
		$now  = '' === $mark ? '' : (string) hex2bin( $mark );
		return bin2hex( 16 === strlen( $now ) ? $now ^ $one : $one );
	}

	/**
	 * The unknown files found through one link past the ones named, as one issue at the link (see via_named()):
	 * high when any of them is a PHP file.
	 *
	 * @param array  $st    The state.
	 * @param string $link  The link, from the main folder.
	 * @param int    $named Files named through it.
	 * @param int    $php   PHP files not named.
	 * @param int    $other Other files not named.
	 * @param string $mark  The counted files (see count_mark()).
	 */
	private static function via_more( array &$st, $link, $named, $php, $other, $mark ) {
		$more = (int) $php + (int) $other;
		/* translators: 1: number of files, 2: number of files named, 3: folder */
		$what = sprintf( _n( 'Through this link, %1$d more unknown file is among WordPress\'s own files, past the first %2$d named. The link leads to %3$s.', 'Through this link, %1$d more unknown files are among WordPress\'s own files, past the first %2$d named. The link leads to %3$s.', $more, 'doctorx-hardening' ), $more, (int) $named, self::folder_shown( self::real_dir( self::root() . $link ) ) );
		if ( $php > 0 ) {
			/* translators: %d: number of files */
			$what .= ' ' . sprintf( _n( '%d of them is a PHP file.', '%d of them are PHP files.', (int) $php, 'doctorx-hardening' ), (int) $php );
		}
		self::add( $st, 'core_unknown', $php > 0 ? 'high' : 'low', $link, $what, __( 'Look at the files in the folder the link leads to. If you or your host did not make the link, delete the link (not the folder it leads to), and delete any file there you did not put there.', 'doctorx-hardening' ), md5( $what . '|' . $mark ), '', 'more' );
	}

	/**
	 * The unknown files found through links among WordPress's own files where none is named, once MAX_NAMED are
	 * named in all (see via_named()), as one issue: high when any of them is a PHP file.
	 *
	 * @param array $st The state.
	 * @param array $g  The counts (see named()).
	 */
	private static function via_over( array &$st, array $g ) {
		$more = (int) $g[1] + (int) $g[2];
		/* translators: 1: number of files, 2: number of files named */
		$what = sprintf( _n( 'Through links among WordPress\'s own files, %1$d more unknown file was found, through a link where none is named. The scan names at most %2$d files found through links one by one and counts the others, so they cannot push other issues off the list.', 'Through links among WordPress\'s own files, %1$d more unknown files were found, through links where none is named. The scan names at most %2$d files found through links one by one and counts the others, so they cannot push other issues off the list.', $more, 'doctorx-hardening' ), $more, self::MAX_NAMED );
		if ( $g[1] > 0 ) {
			/* translators: %d: number of files */
			$what .= ' ' . sprintf( _n( '%d of them is a PHP file.', '%d of them are PHP files.', (int) $g[1], 'doctorx-hardening' ), (int) $g[1] );
		}
		self::add( $st, 'core_unknown', $g[1] > 0 ? 'high' : 'low', '', $what, __( 'Look for links in wp-admin and wp-includes that WordPress.org does not list, and at the folders they lead to. Delete any link you or your host did not make (not the folder it leads to).', 'doctorx-hardening' ), md5( $what . '|' . $g[3] ), '', 'over' );
	}

	/**
	 * A link the walk did not follow because it already went through MAX_SEEN folders by way of links (see
	 * follow()): counted for the check's note, and the first 20 named (a folder full of links, as a node_modules
	 * made by pnpm, would otherwise fill the list of issues; one marked as ignored takes no place among them, see
	 * link_named()). One the unknown-files check already named (in wp-admin or wp-includes, which both walk) is not
	 * named twice. Nor is one link met again, under the same path or another (through a link to a folder that holds
	 * it, as by a walk for the files left out of the scan only, see follow()): it is named and counted once, as what
	 * to do is the same (look at the folder it leads to). It is named where it is, in the folder as the disk names it
	 * (see folder_shown()), whatever path the walk met it by, so one marked as ignored stays so when the walk meets
	 * it by another path first. The first MAX_SEEN are remembered and counted: past that, one met again could not be
	 * told from a new one, so the count stops there and the note says "at least" (see shut_note()).
	 *
	 * @param array  $st    The state.
	 * @param array  $cur   The walk's state.
	 * @param string $check The check.
	 * @param string $path  The link.
	 */
	private static function link_many( array &$st, array &$cur, $check, $path ) {
		$real = self::real_dir( dirname( $path ) );
		$key  = substr( md5( $real . basename( $path ) ), 0, 12 );
		if ( isset( $cur['mk'][ $key ] ) ) {
			return;
		}
		if ( ! isset( $cur['mk'] ) || count( $cur['mk'] ) < self::MAX_SEEN ) {
			$cur['mk'][ $key ] = 1;
			$cur['many']       = ( isset( $cur['many'] ) ? (int) $cur['many'] : 0 ) + 1;
		} else {
			$cur['many_over'] = 1;
		}
		$shown = self::folder_shown( $real );
		$rel   = '' === $shown ? self::rel( $path ) : $shown . '/' . basename( $path );
		$sig   = self::fingerprint( $path );
		if ( ( 'core_unknown' !== $check && isset( $st['found'][ DoctorX_Hardening_Scan::issue_id( 'core_unknown', 'many', $rel ) ] ) ) || ! self::link_named( $st, $cur, $check, 'many', $rel, $sig ) ) {
			return;
		}
		/* translators: %d: number of folders */
		self::add( $st, $check, 'medium', $rel, sprintf( __( 'The scan did not go through this link, so files that can only be reached through it were not checked. It had already gone through %d folders by way of links, the most it keeps track of, and follows no more links after that, so links that lead round in a circle can never hold it.', 'doctorx-hardening' ), self::MAX_SEEN ), __( 'Look at the folder the link leads to yourself. If you or your host did not make the link, delete the link (not the folder it leads to).', 'doctorx-hardening' ), $sig, '', 'many' );
	}

	/**
	 * The names in a folder, as scandir() sorts them (the walk goes on from the same place in the next step).
	 *
	 * @param string $dir The folder.
	 * @return string[]|null An empty list when it is not a folder (any more); null when it cannot be opened.
	 */
	private static function list_dir( $dir ) {
		if ( ! is_dir( $dir ) ) {
			return array();
		}
		try {
			// Opened once here first: scandir() gives a PHP warning on a folder it cannot open, this does not.
			new FilesystemIterator( $dir );
		} catch ( \Throwable $e ) {
			return null;
		}
		$list = is_executable( $dir ) ? scandir( $dir ) : false;
		return is_array( $list ) ? $list : null;
	}

	/**
	 * A folder a walk could not open: named, as the files in it were not checked, and kept for the check's note (the
	 * first 20 by name, the rest counted, so a site with many such folders keeps a short note).
	 *
	 * @param array  $st    The state.
	 * @param array  $cur   The walk's state.
	 * @param string $check The check.
	 * @param string $dir   The folder.
	 */
	private static function folder_unread( array &$st, array &$cur, $check, $dir ) {
		if ( count( $cur['shut'] ) < 20 ) {
			$cur['shut'][] = self::rel( rtrim( $dir, '/' ) );
		} else {
			$cur['shut_more'] = ( isset( $cur['shut_more'] ) ? (int) $cur['shut_more'] : 0 ) + 1;
		}
		self::add( $st, $check, 'medium', self::rel( rtrim( $dir, '/' ) ), __( 'The scan could not open this folder, so the files in it were not checked.', 'doctorx-hardening' ), __( 'Check the folder\'s permissions: the web server must be able to read it. If you do not know the folder, look at what is in it.', 'doctorx-hardening' ), self::fingerprint( rtrim( $dir, '/' ) ), '', 'unread' );
	}

	/**
	 * The part of a walk's note that names the folders it could not open, counts the links it did not follow, and
	 * says when there were more links of a kind than were named (see link_named()).
	 *
	 * @param array  $cur   The walk's state.
	 * @param string $check The check.
	 * @return string '' when there were none, else sentences with a space before them.
	 */
	private static function shut_note( array $cur, $check = 'malware' ) {
		$text = '';
		if ( $cur['shut'] ) {
			$more = isset( $cur['shut_more'] ) ? (int) $cur['shut_more'] : 0;
			/* translators: %s: folder names */
			$text = ' ' . sprintf( __( 'Folders the scan could not open (named in the results): %s.', 'doctorx-hardening' ), implode( ', ', $cur['shut'] ) );
			if ( $more ) {
				/* translators: %d: number of folders */
				$text .= ' ' . sprintf( _n( 'And %d more folder.', 'And %d more folders.', $more, 'doctorx-hardening' ), $more );
			}
		}
		$many = isset( $cur['many'] ) ? (int) $cur['many'] : 0;
		if ( $many && ! empty( $cur['many_over'] ) ) {
			/* translators: 1: number of links, 2: number of folders */
			$text .= ' ' . sprintf( _n( 'At least %1$d link was not followed, as the scan had already gone through %2$d folders by way of links (the first 20 are named in the results). Past that many it kept no count, as it could no longer tell a link met again from a new one.', 'At least %1$d links were not followed, as the scan had already gone through %2$d folders by way of links (the first 20 are named in the results). Past that many it kept no count, as it could no longer tell a link met again from a new one.', $many, 'doctorx-hardening' ), $many, self::MAX_SEEN );
		} elseif ( $many ) {
			$text .= ' ' . ( ! empty( $cur['links']['many+'] )
				/* translators: 1: number of links (always more than 20), 2: number of folders */
				? sprintf( _n( '%1$d link was not followed, as the scan had already gone through %2$d folders by way of links (the first 20 are named in the results).', '%1$d links were not followed, as the scan had already gone through %2$d folders by way of links (the first 20 are named in the results).', $many, 'doctorx-hardening' ), $many, self::MAX_SEEN )
				/* translators: 1: number of links, 2: number of folders */
				: sprintf( _n( '%1$d link was not followed, as the scan had already gone through %2$d folders by way of links (named in the results).', '%1$d links were not followed, as the scan had already gone through %2$d folders by way of links (named in the results).', $many, 'doctorx-hardening' ), $many, self::MAX_SEEN ) );
		}
		if ( ! empty( $cur['links']['up+'] ) ) {
			/* translators: %d: number of links */
			$text .= ' ' . sprintf( __( 'More links that lead up out of the site were found than the %d named in the results.', 'doctorx-hardening' ), self::MAX_LINKS );
		}
		if ( ! empty( $cur['links']['in+'] ) ) {
			$text .= ' ' . ( 'core_unknown' === $check
				/* translators: %d: number of links */
				? sprintf( __( 'More links among WordPress\'s own files that lead to folders the scan reads in their own place were found than the %d named in the results.', 'doctorx-hardening' ), self::MAX_LINKS )
				/* translators: %d: number of links */
				: sprintf( __( 'More links in the uploads folder that lead into wp-content were found than the %d named in the results.', 'doctorx-hardening' ), self::MAX_LINKS ) );
		}
		return $text;
	}

	/**
	 * What a file holds, for an issue's fingerprint (an ignored issue shows again when it changes): the hash of its
	 * contents (see DoctorX_Hardening_Core_Sums::file_hash()), or, for a folder or a file that cannot be read, its
	 * size and times.
	 *
	 * @param string $path The file or folder.
	 * @return string
	 */
	private static function fingerprint( $path ) {
		$hash = is_file( $path ) ? DoctorX_Hardening_Core_Sums::file_hash( $path ) : false;
		if ( is_string( $hash ) ) {
			return $hash;
		}
		clearstatcache( true, $path );
		$stat = file_exists( $path ) ? stat( $path ) : false;
		return is_array( $stat ) ? 'stat:' . $stat['ino'] . ':' . $stat['size'] . ':' . $stat['mtime'] . ':' . $stat['ctime'] : 'gone';
	}

	/**
	 * A file's contents, read in parts and never past $max bytes. The size the disk gives is not trusted: a link to a
	 * file in /proc gives 0 and holds far more.
	 *
	 * @param string $path The file.
	 * @param int    $max  The most bytes to read.
	 * @return string|false|null The contents; null when it holds more than $max bytes; false when it cannot be read.
	 */
	private static function read_capped( $path, $max ) {
		if ( ! is_file( $path ) || ! is_readable( $path ) ) {
			return false;
		}
		try {
			$file = new SplFileObject( $path, 'rb' );
			$text = '';
			while ( ! $file->eof() && strlen( $text ) <= $max ) {
				$part = $file->fread( (int) min( 1048576, $max + 1 - strlen( $text ) ) );
				if ( false === $part ) {
					return false;
				}
				if ( '' === $part ) {
					break;
				}
				$text .= $part;
			}
			return strlen( $text ) > $max ? null : $text;
		} catch ( \Throwable $e ) {
			return false;
		}
	}

	/**
	 * Is a folder in the site's main folder walked by the malware check? wp-admin and wp-includes are WordPress's own
	 * (the core checks look at them); .well-known and cgi-bin always, as Wordfence does; any other folder only with
	 * "outside" on.
	 *
	 * @param string $name    The folder's name.
	 * @param bool   $outside Files outside WordPress's own folders are scanned.
	 * @return bool
	 */
	private static function main_folder_walked( $name, $outside ) {
		if ( in_array( $name, array( 'wp-admin', 'wp-includes' ), true ) ) {
			return false;
		}
		return $outside || in_array( $name, array( '.well-known', 'cgi-bin' ), true );
	}

	/**
	 * The names of WordPress's own files in its main folder.
	 *
	 * @return array name => true.
	 */
	private static function core_root_files() {
		$names = array( 'index.php', 'license.txt', 'readme.html', 'wp-activate.php', 'wp-blog-header.php', 'wp-comments-post.php', 'wp-config-sample.php', 'wp-cron.php', 'wp-links-opml.php', 'wp-load.php', 'wp-login.php', 'wp-mail.php', 'wp-settings.php', 'wp-signup.php', 'wp-trackback.php', 'xmlrpc.php' );
		return array_fill_keys( $names, true );
	}

	/**
	 * Read one file for the malware check, so that no file can stop the scan: one the scan fails on is named instead.
	 *
	 * @param array  $st      The state.
	 * @param string $path    The file.
	 * @param string $uploads Where the files are taken as uploads, with a slash: the uploads folder, or the link to it
	 *                        the walk came through (see carry()).
	 * @param int    $max     Files larger than this are not read.
	 * @param array|null $group  For a file in the uploads folder: where it is counted (see up_group()).
	 * @param array|null $groups The walk's counts (see up_named()); null: every PHP file in the uploads folder is named.
	 */
	private static function read_one( array &$st, $path, $uploads, $max, $group = null, &$groups = null ) {
		try {
			self::read_file( $st, $path, $uploads, $max, $group, $groups );
		} catch ( \Throwable $e ) {
			self::unread( $st, $path );
		}
	}

	/**
	 * A file the malware check could not read to the end: named (a settings file as one, see settings_unread()).
	 *
	 * @param array  $st   The state.
	 * @param string $path The file.
	 */
	private static function unread( array &$st, $path ) {
		if ( self::is_settings( basename( $path ) ) ) {
			self::settings_unread( $st, $path );
			return;
		}
		self::add( $st, 'malware', 'medium', self::rel( $path ), __( 'The scan could not read this file to the end, so it was not checked for malware.', 'doctorx-hardening' ), __( 'Look at the file. If it is not part of a plugin or theme you trust, delete it, then run the scan again.', 'doctorx-hardening' ), self::fingerprint( $path ), '', 'unread' );
	}

	/**
	 * Where a file in the uploads folder is counted (see up_named()): the first link in the uploads folder, or to it, on
	 * the way there (the entry's 'g', see carry()), or else the first folder in the uploads folder it is in, or the
	 * uploads folder itself for a file there.
	 *
	 * @param array  $entry   The walk's entry for the file's folder.
	 * @param string $path    The file.
	 * @param string $uploads Where the files are taken as uploads, with a slash (the entry's 'u', see carry()).
	 * @return array|null The place, from the main folder, and what it is (1: a link, 0: a folder, 2: the uploads
	 *                    folder itself); null for a file outside the uploads folder.
	 */
	private static function up_group( array $entry, $path, $uploads ) {
		if ( 0 !== strpos( $path, $uploads ) ) {
			return null;
		}
		if ( isset( $entry['g'] ) ) {
			return array( (string) $entry['g'], 1 );
		}
		$first = strstr( substr( $path, strlen( $uploads ) ), '/', true );
		return false === $first ? array( self::rel( untrailingslashit( $uploads ) ), 2 ) : array( self::rel( $uploads . $first ), 0 );
	}

	/**
	 * Is a PHP file in the uploads folder named in an issue of its own? The first VIA_NAMED in one place (see
	 * up_group()) are, and MAX_NAMED in all; the others are counted, and named together in one issue in their place
	 * when the walk ends (see up_more()), or, in places where none is named, in one issue for all of them (see
	 * up_over()). So a folder full of them, many such folders, or a link to one, cannot fill the list of issues and
	 * push others off it. A file marked as ignored is named (it stays with the ignored issues) and takes no place
	 * among the first ones. One that matches a malware signature is always named (it is not asked here).
	 *
	 * @param array|null $groups The walk's counts, by place (see named()); null: every file is named.
	 * @param array|null $group  The file's place (see up_group()).
	 * @param string     $rel    The file, from the main folder.
	 * @param string     $path   The file.
	 * @param string     $sig    What its issue would be now.
	 * @return bool
	 */
	private static function up_named( &$groups, $group, $rel, $path, $sig ) {
		if ( ! is_array( $groups ) || ! is_array( $group ) ) {
			return true;
		}
		if ( null === self::$ign ) {
			self::$ign = DoctorX_Hardening_Scan::ignored();
		}
		$id = DoctorX_Hardening_Scan::issue_id( 'malware', 'sig', $rel );
		if ( isset( self::$ign[ $id ] ) && DoctorX_Hardening_Scan::is_ignored( array( 'id' => $id, 'sig' => $sig ), self::$ign ) ) {
			return true;
		}
		return self::named( $groups, (string) $group[0], (int) $group[1], true, $rel, $path );
	}

	/**
	 * The PHP files in one place in the uploads folder past the ones named, as one issue there (see up_named()).
	 *
	 * @param array  $st The state.
	 * @param string $at The place, from the main folder: a link in the uploads folder, or a folder in it.
	 * @param array  $g  Its counts (see named()).
	 */
	private static function up_more( array &$st, $at, array $g ) {
		$more  = (int) $g[1];
		$named = (int) $g[0];
		if ( 1 === (int) $g[4] ) {
			/* translators: 1: number of files, 2: number of files named, 3: folder */
			$what = sprintf( _n( 'Through this link, %1$d more PHP file is in the uploads folder, past the first %2$d named. The link leads to %3$s.', 'Through this link, %1$d more PHP files are in the uploads folder, past the first %2$d named. The link leads to %3$s.', $more, 'doctorx-hardening' ), $more, $named, self::folder_shown( self::real_dir( path_is_absolute( $at ) ? $at : self::root() . $at ) ) );
			$fix  = __( 'Look at the PHP files in the folder the link leads to. If you or your host did not make the link, delete the link (not the folder it leads to), then change every administrator\'s password.', 'doctorx-hardening' );
		} elseif ( 2 === (int) $g[4] ) {
			/* translators: 1: number of files, 2: number of files named */
			$what = sprintf( _n( '%1$d more PHP file is in the uploads folder itself, past the first %2$d named.', '%1$d more PHP files are in the uploads folder itself, past the first %2$d named.', $more, 'doctorx-hardening' ), $more, $named );
			$fix  = __( 'Look at the PHP files here. Delete the ones you did not put there, then change every administrator\'s password.', 'doctorx-hardening' );
		} else {
			/* translators: 1: number of files, 2: number of files named */
			$what = sprintf( _n( '%1$d more PHP file is in this folder in the uploads folder, or in the folders in it, past the first %2$d named.', '%1$d more PHP files are in this folder in the uploads folder, or in the folders in it, past the first %2$d named.', $more, 'doctorx-hardening' ), $more, $named );
			$fix  = __( 'Look at the PHP files here. Delete the ones you did not put there, then change every administrator\'s password.', 'doctorx-hardening' );
		}
		$what .= ' ' . __( 'Uploads should hold pictures and documents only, and a PHP file there is often a backdoor.', 'doctorx-hardening' );
		self::add( $st, 'malware', 'high', $at, $what, $fix, md5( $what . '|' . $g[3] ), '', 'more' );
	}

	/**
	 * The PHP files in places in the uploads folder where none is named, once MAX_NAMED are named in all (see
	 * up_named()), as one issue at the uploads folder.
	 *
	 * @param array  $st The state.
	 * @param string $at The uploads folder, from the main folder.
	 * @param array  $g  The counts (see named()).
	 */
	private static function up_over( array &$st, $at, array $g ) {
		$more  = (int) $g[1];
		/* translators: 1: number of files, 2: number of files named */
		$what  = sprintf( _n( '%1$d more PHP file is in the uploads folder, in a place where none is named. The scan names at most %2$d PHP files in the uploads folder one by one and counts the others, so they cannot push other issues off the list.', '%1$d more PHP files are in the uploads folder, in places where none is named. The scan names at most %2$d PHP files in the uploads folder one by one and counts the others, so they cannot push other issues off the list.', $more, 'doctorx-hardening' ), $more, self::MAX_NAMED );
		$what .= ' ' . __( 'Uploads should hold pictures and documents only, and a PHP file there is often a backdoor.', 'doctorx-hardening' );
		self::add( $st, 'malware', 'high', $at, $what, __( 'Look for PHP files in the uploads folder (your host\'s file manager can search by name). Delete the ones you did not put there, then change every administrator\'s password.', 'doctorx-hardening' ), md5( $what . '|' . $g[3] ), '', 'over' );
	}

	/**
	 * Read one file for the malware check.
	 *
	 * @param array  $st      The state.
	 * @param string $path    The file.
	 * @param string $uploads Where the files are taken as uploads, with a slash: the uploads folder, or the link to it
	 *                        the walk came through (see carry()).
	 * @param int    $max     Files larger than this are not read.
	 * @param array|null $group  For a file in the uploads folder: where it is counted (see up_group()).
	 * @param array|null $groups The walk's counts (see up_named()); null: every PHP file in the uploads folder is named.
	 */
	private static function read_file( array &$st, $path, $uploads, $max, $group = null, &$groups = null ) {
		$name      = basename( $path );
		$in_up     = 0 === strpos( $path, $uploads );
		$is_php    = self::is_php( $name );
		$is_set    = self::is_settings( $name );
		$is_config = $in_up && $is_set;
		if ( ( ! $is_php && ! $is_set ) || ! is_file( $path ) ) {
			return;
		}
		// The size the disk gives is believed only when it is too large (see read_capped()).
		$text = (int) filesize( $path ) > $max ? null : self::read_capped( $path, $max );
		if ( null === $text && $is_php && ! $is_set ) {
			++$st['skipped'];
			$print = $in_up ? self::fingerprint( $path ) : '';
			if ( $in_up && self::up_named( $groups, $group, self::rel( $path ), $path, $print ) ) {
				// Too large to read, but a PHP file in uploads is an issue whatever it holds.
				self::add( $st, 'malware', 'high', self::rel( $path ), __( 'A PHP file is in the uploads folder. Uploads should hold pictures and documents only, and a PHP file there is often a backdoor.', 'doctorx-hardening' ), __( 'Look at the file. If you did not put it there, delete it, then change every administrator\'s password.', 'doctorx-hardening' ), $print, '', 'sig' );
			}
			return;
		}
		if ( ! is_string( $text ) ) {
			self::unread( $st, $path );
			return;
		}
		if ( $is_set ) {
			self::php_settings( $st, $path, $text );
			if ( ! $in_up ) {
				return;
			}
		}
		if ( $is_php && self::firewall_data( $path, $text ) ) {
			return;
		}
		$rel  = self::rel( $path );
		$skip = array();
		if ( $is_php && ! $in_up && self::translation_data( $path, $text ) ) {
			// Only text: its one long line is not hidden code. Every other signature still runs on it.
			$skip = array( 'long-line' );
		}
		$sig = self::match( $text, $is_config ? 'config' : 'php', $skip );
		if ( $sig ) {
			$level = $in_up && $is_php ? 'critical' : $sig['level'];
			self::add( $st, 'malware', $level, $rel, $sig['what'] . ( $in_up && $is_php ? ' ' . __( 'It is a PHP file in the uploads folder.', 'doctorx-hardening' ) : '' ), __( 'Look at the file. If it is not part of a plugin or theme you trust, delete it (or restore the plugin or theme from a clean copy), then change every administrator\'s password and look for other changed files.', 'doctorx-hardening' ), md5( $text ), '', 'sig' );
		} elseif ( $in_up && $is_php && ! self::silent( $text ) && self::up_named( $groups, $group, $rel, $path, md5( $text ) ) ) {
			self::add( $st, 'malware', 'high', $rel, __( 'A PHP file is in the uploads folder. Uploads should hold pictures and documents only, and a PHP file there is often a backdoor.', 'doctorx-hardening' ), __( 'Look at the file. If you did not put it there, delete it, then change every administrator\'s password.', 'doctorx-hardening' ), md5( $text ), '', 'sig' );
		}
	}

	/**
	 * Is a file one of WordPress's translation files (name.l10n.php, made by WordPress 6.5 and later) that holds
	 * nothing but text: a list of quoted strings, returned? Such a file cannot run anything, but a translated sentence
	 * that names a PHP function, such as "eval()" in a security plugin's words, would match the long-line signature on
	 * its one long line. Only that signature is left out for such a file; every other one still runs on it.
	 *
	 * The file must open with "<?php" and a space, tab or line end (anything else after "<?php" is not an opening tag,
	 * and a later "<?php" inside a string would run). Then, with the quoted strings taken out, only "return", square
	 * brackets, "=>", commas, dots, numbers and PHP's own spaces may be left. A call, a variable, a comment or a
	 * closing tag leaves other characters, and the file is read as usual. Never where PHP may read scripts in another
	 * character set (zend.multibyte, here or in a settings file of the file's folder or a folder above it): in one,
	 * a byte that looks like a backslash can be half a character, and UTF-7 hides code in plain letters.
	 *
	 * @param string $path The file.
	 * @param string $text Its contents.
	 * @return bool
	 */
	private static function translation_data( $path, $text ) {
		if ( '.l10n.php' !== strtolower( substr( $path, -9 ) ) || 1 !== preg_match( '/\A<\?php[ \t\r\n]/', $text ) || self::ini_on( (string) ini_get( 'zend.multibyte' ) ) || self::encoding_set_near( $path ) ) {
			return false;
		}
		$rest = preg_replace( '/\'(?:[^\'\\\\]++|\\\\.)*+\'|"(?:[^"\\\\$]++|\\\\.)*+"/s', '', substr( $text, 5 ) );
		return is_string( $rest ) && 1 === preg_match( '/\A[ \t\r\n]++return[ \t\r\n]*+\[[\[\]=>,.0-9 \t\r\n]*+;[ \t\r\n]*+\z/', $rest );
	}

	/**
	 * Does a server settings file in the file's folder, or in a folder above it up to the highest site folder (the
	 * main folder, the folder that holds wp-content, or the home folder above WordPress), make PHP read scripts in
	 * another character set (zend.multibyte, zend.script_encoding), or set PHP settings from a variable that may carry
	 * them? PHP takes these per folder, so the scan's own setting does not tell. A file outside the site's folders, a
	 * settings file that cannot be read in full, or one with any line the scan reports (see settings_read()), counts
	 * as yes; but a line that only runs another file is passed over when the owner marked that issue as ignored and
	 * the settings file has not changed since (see run_trusted()).
	 *
	 * @param string $path The file.
	 * @return bool
	 */
	private static function encoding_set_near( $path ) {
		$dir  = dirname( wp_normalize_path( $path ) );
		$stop = '';
		// Up to the highest site folder that holds the file: a settings file in the home folder above WordPress counts.
		foreach ( array( ABSPATH, dirname( wp_normalize_path( WP_CONTENT_DIR ) ), self::home_dir() ) as $root ) {
			$root = untrailingslashit( wp_normalize_path( (string) $root ) );
			if ( '' !== $root && 0 === strpos( $dir . '/', $root . '/' ) && ( '' === $stop || strlen( $root ) < strlen( $stop ) ) ) {
				$stop = $root;
			}
		}
		if ( '' === $stop ) {
			return true;
		}
		while ( true ) {
			foreach ( self::settings_names() as $one ) {
				$got = self::near_read( $dir . '/' . $one, '.htaccess' !== $one );
				if ( null !== $got && ( $got['bad'] || ( $got['run'] && ! self::run_trusted( $dir . '/' . $one, $got['md5'] ) ) ) ) {
					return true;
				}
			}
			if ( strlen( $dir ) <= strlen( $stop ) ) {
				return false;
			}
			$dir = dirname( $dir );
		}
	}

	/**
	 * What a settings file near a translation file says (see encoding_set_near()), kept for one scan step only and
	 * read again when the file's size or times change: one step handles many translation files, and WP-CLI runs
	 * every step in one go, while a settings file may change.
	 *
	 * @param string $file The settings file.
	 * @param bool   $ini  A PHP settings file (not .htaccess).
	 * @return array|null null when there is no such file; else 'bad' (it may make PHP read scripts in another
	 *                    character set, or it could not be read in full), 'run' (it runs another file) and 'md5'.
	 */
	private static function near_read( $file, $ini ) {
		clearstatcache( true, $file );
		if ( ! is_file( $file ) ) {
			return null;
		}
		$stat = stat( $file );
		$key  = $file . '|' . ( is_array( $stat ) ? $stat['ino'] . '|' . $stat['size'] . '|' . $stat['mtime'] . '|' . $stat['ctime'] : '' );
		if ( ! isset( self::$near[ $key ] ) ) {
			$text = self::read_capped( $file, self::max_bytes() );
			if ( ! is_string( $text ) ) {
				self::$near[ $key ] = array( 'bad' => true, 'run' => false, 'md5' => '' );
			} else {
				$got                = self::settings_read( $text, $ini );
				self::$near[ $key ] = array( 'bad' => $got['enc'] || $got['var'], 'run' => array() !== $got['run'], 'md5' => md5( $text ) );
			}
		}
		return self::$near[ $key ];
	}

	/**
	 * Has the owner marked a settings file's "runs another file" issue as ignored, and is the file unchanged since?
	 * Then the file it runs is one the owner trusts (another security plugin's early file, as a rule). Asked each
	 * time: the ignored list may change while a scan runs.
	 *
	 * @param string $file The settings file.
	 * @param string $md5  The md5 of its contents.
	 * @return bool
	 */
	private static function run_trusted( $file, $md5 ) {
		$ignored = DoctorX_Hardening_Scan::ignored();
		$id      = DoctorX_Hardening_Scan::issue_id( 'malware', 'set', self::rel( $file ) );
		return isset( $ignored[ $id ]['sig'] ) && (string) $md5 === (string) $ignored[ $id ]['sig'];
	}

	/**
	 * The names of the server settings files the scan reads: .htaccess (Apache), .user.ini (PHP-FPM and CGI, or the
	 * name this server gives it) and php.ini (CGI).
	 *
	 * @return string[]
	 */
	private static function settings_names() {
		static $names = null;
		if ( null === $names ) {
			$names = array( '.htaccess', '.user.ini', 'php.ini' );
			$user  = basename( (string) ini_get( 'user_ini.filename' ) );
			if ( '' !== $user && ! in_array( strtolower( $user ), $names, true ) ) {
				$names[] = $user;
			}
		}
		return $names;
	}

	/**
	 * Is a file name one of the server settings files?
	 *
	 * @param string $name The file name.
	 * @return bool
	 */
	private static function is_settings( $name ) {
		return in_array( strtolower( (string) $name ), array_map( 'strtolower', self::settings_names() ), true );
	}

	/**
	 * A server settings file the scan could not read in full (too large, or the scan failed on it): it is named, as
	 * PHP or the web server still applies it.
	 *
	 * @param array  $st   The state.
	 * @param string $path The file.
	 */
	private static function settings_unread( array &$st, $path ) {
		self::add( $st, 'malware', 'medium', self::rel( $path ), __( 'A server settings file is too large for the scan to read, or the scan could not read it to the end, so the lines in it that change how PHP runs could not be checked.', 'doctorx-hardening' ), __( 'Look at the file. A settings file is normally a few lines long: if you or your host did not make it this way, take out what you do not know.', 'doctorx-hardening' ), self::fingerprint( $path ), '', 'set' );
	}

	/**
	 * A server settings file (.user.ini, .htaccess or php.ini): does a line in it make PHP run another file before or
	 * after every page (auto_prepend_file, auto_append_file), or read scripts in another character set
	 * (zend.multibyte, zend.script_encoding)? Attackers use both to run code from a file no scan reads as PHP.
	 *
	 * The file is read the way PHP and Apache read it (see settings_read()), and the check fails closed: a line that
	 * names one of these settings is reported unless it is in a plain form whose meaning is certain. A line that runs
	 * this plugin's own early firewall, or Wordfence's (wordfence-waf.php where Wordfence puts it), is left alone,
	 * when that file is really there and holds no malware.
	 *
	 * @param array  $st   The state.
	 * @param string $path The file.
	 * @param string $text Its contents.
	 */
	private static function php_settings( array &$st, $path, $text ) {
		$got = self::settings_read( $text, '.htaccess' !== strtolower( basename( $path ) ) );
		$rel = self::rel( $path );
		if ( $got['run'] ) {
			/* translators: %s: one or more file names, or the lines that name them */
			self::add( $st, 'malware', 'high', $rel, sprintf( __( 'A server settings file makes PHP run another file with every page, or sets PHP settings from the request: %s', 'doctorx-hardening' ), implode( ', ', $got['run'] ) ), __( 'If you, your host or a security plugin you use put this line there, mark the issue as ignored. If not, look at the file it names, take the line out, then change every administrator\'s password.', 'doctorx-hardening' ), md5( $text ), '', 'set' );
		}
		if ( $got['enc'] ) {
			self::add( $st, 'malware', 'medium', $rel, __( 'A server settings file makes PHP read scripts in another character set (zend.multibyte or zend.script_encoding). Code can hide in such a script where a scan reads only text.', 'doctorx-hardening' ), __( 'If you or your host need this for a site written in another character set, mark the issue as ignored. If not, take the line out.', 'doctorx-hardening' ), md5( $text ), '', 'set-enc' );
		}
	}

	/**
	 * What a server settings file asks PHP to do.
	 *
	 * PHP's own ini files (.user.ini, php.ini) end a line at \r\n, \r or \n, and a line that starts with ";" (after
	 * spaces or tabs) is a comment. Apache ends a line at \n only, joins a line that ends in a backslash to the next
	 * one, and a line that starts with "#" is a comment; both readings of an Apache file are looked at, so a line is
	 * never missed whichever way it is read.
	 *
	 * @param string $text The file.
	 * @param bool   $ini  Whether it is one of PHP's own ini files (else Apache's .htaccess).
	 * @return array 'run' (the files PHP is made to run, or the lines that may make it run one), 'enc' (another
	 *               character set is turned on) and 'var' (PHP settings are set from a variable).
	 */
	private static function settings_read( $text, $ini ) {
		$out  = array(
			'run' => array(),
			'enc' => false,
			'var' => false,
		);
		$text = (string) preg_replace( '/\A\xEF\xBB\xBF/', '', (string) $text );
		if ( $ini ) {
			$lines = preg_split( '/\r\n|\r|\n/', $text );
		} else {
			$lines = array_merge( explode( "\n", $text ), explode( "\n", (string) preg_replace( '/\\\\\r?\n/', '', $text ) ) );
		}
		foreach ( $lines as $line ) {
			if ( $ini ) {
				self::ini_line( $out, $line );
			} else {
				self::apache_line( $out, $line );
			}
		}
		$out['run'] = array_values( array_unique( $out['run'] ) );
		return $out;
	}

	/**
	 * One line of a PHP ini file. Only these plain forms are left alone (the setting's name, "=", then the value,
	 * then spaces and an optional ";" comment):
	 * auto_prepend_file or auto_append_file set to nothing (empty, "", '', none, off, no, false, null) or to the
	 * full path of a known file, in quotes or not; zend.multibyte set to an "off" value; zend.script_encoding set to
	 * nothing. PHP joins values written next to each other, expands constants and ${...} variables, and reads
	 * 2 or E_ALL as "on": any other form is reported.
	 *
	 * @param array  $out  What the file asks (see settings_read()).
	 * @param string $line The line.
	 */
	private static function ini_line( array &$out, $line ) {
		$body = ltrim( $line, " \t" );
		if ( '' === $body || ';' === $body[0] ) {
			return;
		}
		$low = strtolower( $body );
		if ( false !== strpos( $low, 'auto_prepend_file' ) || false !== strpos( $low, 'auto_append_file' ) ) {
			if ( ! preg_match( '/^auto_(?:prepend|append)_file[ \t]*=[ \t]*(?:([A-Za-z0-9_.\/:\\\\-]*)|"([^"$\\\\\r\n]*)"|\'([^\'\r\n]*)\')[ \t]*(?:;.*)?$/is', $body, $m ) ) {
				$out['run'][] = self::shown( $body );
			} else {
				$quoted = isset( $m[2] ) && '' !== $m[2] ? $m[2] : ( isset( $m[3] ) ? $m[3] : '' );
				$value  = '' !== $m[1] ? $m[1] : $quoted;
				$empty  = '' !== $m[1] ? in_array( strtolower( $m[1] ), array( 'none', 'off', 'no', 'false', 'null' ), true ) : '' === $quoted;
				if ( ! $empty && '' !== $value && ! self::known_run( $value ) ) {
					$out['run'][] = self::shown( $value );
				}
			}
		}
		if ( false !== strpos( $low, 'zend.multibyte' ) || false !== strpos( $low, 'zend.script_encoding' ) ) {
			$off = array( '', 'none', 'off', 'no', 'false', 'null', '0' );
			if ( preg_match( '/^zend\.multibyte[ \t]*=[ \t]*(?:([A-Za-z0-9]*)|"([A-Za-z0-9]*)"|\'([A-Za-z0-9]*)\')[ \t]*(?:;.*)?$/is', $body, $m ) ) {
				$on = '' !== $m[1] ? ! in_array( strtolower( $m[1] ), $off, true ) : self::ini_on( isset( $m[3] ) && '' !== $m[3] ? $m[3] : ( isset( $m[2] ) ? $m[2] : '' ) );
			} else {
				$on = ! preg_match( '/^zend\.script_encoding[ \t]*=[ \t]*(?:none|off|no|false|null|""|\'\')?[ \t]*(?:;.*)?$/is', $body );
			}
			$out['enc'] = $out['enc'] || $on;
		}
	}

	/**
	 * One line of an Apache .htaccess file, split into words as Apache splits it (spaces, tabs, \v, \f and \r part
	 * them; a word may be in quotes; a "#" starts a comment only at the start of the line).
	 *
	 * Reported: php_value or php_admin_value setting auto_prepend_file or auto_append_file to anything but none or
	 * the full path of a known file; php_flag on either (it runs a file named "1" or "0"); zend.multibyte turned on
	 * or zend.script_encoding set; a PHP_VALUE or PHP_ADMIN_VALUE variable (which PHP-FPM reads settings from: SetEnv,
	 * SetEnvIf, a rewrite rule's E= flag) that names one of these settings or is built from the request; a rewrite
	 * rule's E= flag whose variable name is built (from the request, or with a backslash), as it can become
	 * PHP_VALUE; and ${...}, which Apache fills in when it reads the file. A RewriteCond line sets nothing and is
	 * passed over (the usual rule against CVE-2024-4577 names auto_prepend_file in one).
	 *
	 * @param array  $out  What the file asks (see settings_read()).
	 * @param string $line The line.
	 */
	private static function apache_line( array &$out, $line ) {
		$body = ltrim( $line, " \t\n\r\x0B\x0C" );
		if ( '' === $body || '#' === $body[0] ) {
			return;
		}
		$words = self::apache_words( $body );
		$first = isset( $words[0] ) ? strtolower( $words[0] ) : '';
		if ( 'rewritecond' === $first ) {
			return;
		}
		$loose = strtolower( str_replace( '\\', '', $body ) );
		$runs  = (bool) preg_match( '/auto_(?:prepend|append)_file/', $loose );
		$encs  = (bool) preg_match( '/zend\.(?:multibyte|script_encoding)/', $loose );
		if ( false !== strpos( $body, '${' ) ) {
			$out['var']   = true;
			$out['run'][] = self::shown( $body );
			return;
		}
		if ( in_array( $first, array( 'php_value', 'php_admin_value', 'php_flag', 'php_admin_flag' ), true ) ) {
			$name  = isset( $words[1] ) ? strtolower( $words[1] ) : '';
			$value = isset( $words[2] ) ? $words[2] : '';
			$flag  = 'php_flag' === $first || 'php_admin_flag' === $first;
			$plain = 3 === count( $words );
			$loose = str_replace( '\\', '', $name );
			if ( preg_match( '/auto_(?:prepend|append)_file/', $loose ) ) {
				if ( $flag || ! $plain || ! in_array( $name, array( 'auto_prepend_file', 'auto_append_file' ), true ) ) {
					$out['run'][] = self::shown( $body );
				} elseif ( '' !== $value && 'none' !== strtolower( $value ) && ! self::known_run( $value ) ) {
					$out['run'][] = self::shown( $value );
				}
			} elseif ( preg_match( '/zend\.(?:multibyte|script_encoding)/', $loose ) ) {
				$value = 'none' === strtolower( $value ) && ! $flag ? '' : $value;
				if ( ! $plain || 'zend.multibyte' !== $name ) {
					$on = ! $plain || 'zend.script_encoding' !== $name || $flag || '' !== $value;
				} else {
					$on = $flag ? 'on' === strtolower( $value ) || '1' === $value : self::ini_on( $value );
				}
				$out['enc'] = $out['enc'] || $on;
			}
			return;
		}
		// mod_rewrite passes over any space (space, tab, \v, \f, \r) after "[" or ",": all are allowed here, and quotes.
		if ( preg_match_all( '/[\[,][ \t\n\r\x0B\x0C"\']*+(?:e|env)[ \t\n\r\x0B\x0C"\']*=[ \t\n\r\x0B\x0C"\']*!?([^:,\]]*)/i', $body, $em ) ) {
			foreach ( $em[1] as $name ) {
				// Only a plain name is left alone: one built from the request or with any other sign may become PHP_VALUE.
				if ( ! preg_match( '/\A[A-Za-z0-9_.-]*[ \t\n\r\x0B\x0C"\']*\z/', $name ) ) {
					$out['var']   = true;
					$out['run'][] = self::shown( $body );
				}
			}
		}
		if ( preg_match( '/php_(?:admin_)?value/', $loose ) ) {
			if ( preg_match( '/%\{|%[0-9]|\$[0-9{]/', $body ) ) {
				$out['var']   = true;
				$out['run'][] = self::shown( $body );
			} elseif ( $runs ) {
				$out['run'][] = self::shown( $body );
			}
			$out['enc'] = $out['enc'] || $encs;
		}
	}

	/**
	 * A line of an Apache settings file split into its words, as Apache's ap_getword_conf() splits it.
	 *
	 * @param string $line The line.
	 * @return string[]
	 */
	private static function apache_words( $line ) {
		$cut   = strpos( $line, "\0" );
		$line  = false === $cut ? $line : substr( $line, 0, $cut );
		$space = " \t\n\r\x0B\x0C";
		$len   = strlen( $line );
		$words = array();
		$i     = 0;
		while ( true ) {
			while ( $i < $len && false !== strpos( $space, $line[ $i ] ) ) {
				++$i;
			}
			if ( $i >= $len ) {
				break;
			}
			$quote = $line[ $i ];
			$word  = '';
			if ( '"' === $quote || "'" === $quote ) {
				++$i;
				while ( $i < $len && $quote !== $line[ $i ] ) {
					if ( '\\' === $line[ $i ] && $i + 1 < $len && ( $quote === $line[ $i + 1 ] || '\\' === $line[ $i + 1 ] ) ) {
						++$i;
					}
					$word .= $line[ $i ];
					++$i;
				}
				++$i;
			} else {
				while ( $i < $len && false === strpos( $space, $line[ $i ] ) ) {
					if ( '\\' === $line[ $i ] && $i + 1 < $len && '\\' === $line[ $i + 1 ] ) {
						++$i;
					}
					$word .= $line[ $i ];
					++$i;
				}
			}
			$words[] = $word;
		}
		return $words;
	}

	/**
	 * Is a setting's value "on", as PHP reads a yes-or-no setting: true, yes or on, or else what C's atoi() makes of
	 * it (spaces, a sign, then digits, so "1e1000" and "1abc" are on). Any digit other than 0 in those digits counts as
	 * on, even where atoi() would wrap a huge number round to 0.
	 *
	 * @param string $value The value.
	 * @return bool
	 */
	private static function ini_on( $value ) {
		$value = (string) $value;
		return in_array( strtolower( $value ), array( 'true', 'yes', 'on' ), true ) || 1 === preg_match( '/\A[ \t\n\r\x0B\x0C]*+[+-]?0*+[1-9]/', $value );
	}

	/**
	 * Is a value the full path of a file PHP may run first with every page: this plugin's early firewall, or
	 * Wordfence's wordfence-waf.php where Wordfence puts it? The file must be there, be the same file on disk
	 * (compared by its real path) and hold no malware; Wordfence's must load Wordfence's firewall.
	 *
	 * @param string $value The value.
	 * @return bool
	 */
	private static function known_run( $value ) {
		$value = (string) $value;
		// A NUL byte is never part of a real path (and realpath() refuses it): the value is another file.
		if ( false !== strpos( $value, "\0" ) || ! preg_match( '#^(?:/|[A-Za-z]:[\\\\/])#', $value ) ) {
			return false;
		}
		$real = realpath( $value );
		return false !== $real && in_array( $real, self::known_runs(), true );
	}

	/**
	 * The real paths of the files PHP may run first with every page (see known_run()).
	 *
	 * @return string[]
	 */
	private static function known_runs() {
		static $seen = array();
		$known = array();
		$list  = array();
		if ( class_exists( 'DoctorX_Hardening_Firewall', false ) && is_callable( array( 'DoctorX_Hardening_Firewall', 'boot_file' ) ) ) {
			$list[] = (string) DoctorX_Hardening_Firewall::boot_file();
		}
		$dirs = array( ABSPATH, WP_CONTENT_DIR, self::home_dir() );
		if ( defined( 'WORDFENCE_WAF_PREPEND_DIRECTORY' ) ) {
			$dirs[] = (string) constant( 'WORDFENCE_WAF_PREPEND_DIRECTORY' );
		}
		foreach ( $dirs as $dir ) {
			if ( '' !== (string) $dir ) {
				$list[] = untrailingslashit( wp_normalize_path( (string) $dir ) ) . '/wordfence-waf.php';
			}
		}
		foreach ( $list as $file ) {
			$real = '' === $file ? false : realpath( $file );
			if ( false !== $real ) {
				clearstatcache( true, $real );
			}
			if ( false === $real || ! is_file( $real ) ) {
				continue;
			}
			// Read again when the file changes: one scan step can run long, and a known name is not enough.
			$key = $real . '|' . (int) filemtime( $real ) . '|' . (int) filesize( $real );
			if ( ! isset( $seen[ $key ] ) ) {
				$text         = self::read_capped( $real, 65536 );
				$seen[ $key ] = is_string( $text ) && ! self::match( $text, 'php' ) && ( 'wordfence-waf.php' !== basename( $real ) || false !== strpos( $text, 'waf/bootstrap.php' ) );
			}
			if ( $seen[ $key ] ) {
				$known[] = $real;
			}
		}
		return $known;
	}

	/**
	 * The site's home folder when WordPress lives in a folder below it (the site's address is example.com and
	 * WordPress is in example.com/wp), else ''.
	 *
	 * @return string
	 */
	private static function home_dir() {
		$home = trailingslashit( (string) wp_parse_url( home_url(), PHP_URL_PATH ) );
		$site = trailingslashit( (string) wp_parse_url( site_url(), PHP_URL_PATH ) );
		if ( $home === $site || 0 !== strpos( $site, $home ) ) {
			return '';
		}
		$rel = substr( $site, strlen( $home ) );
		$abs = trailingslashit( wp_normalize_path( ABSPATH ) );
		return substr( $abs, -strlen( $rel ) ) === $rel ? untrailingslashit( substr( $abs, 0, -strlen( $rel ) ) ) : '';
	}

	/**
	 * A value or line as the issue shows it: control characters as spaces, at most 200 characters.
	 *
	 * @param string $text The text.
	 * @return string
	 */
	private static function shown( $text ) {
		$text = trim( (string) preg_replace( '/[\x00-\x1F\x7F]+/', ' ', (string) $text ) );
		$text = strlen( $text ) > 200 ? substr( $text, 0, 200 ) . '...' : $text;
		return wp_check_invalid_utf8( $text, true );
	}

	/**
	 * Is a file one of a firewall's own data files: in this plugin's firewall data folder or in Wordfence's wflogs
	 * folder, and stopping PHP at its first statement, so it cannot run? Such files hold the requests that were
	 * refused and the addresses and paths to block, which look like attacks on purpose. Any other file in those
	 * folders is read as usual.
	 *
	 * @param string $path The file.
	 * @param string $text Its contents.
	 * @return bool
	 */
	private static function firewall_data( $path, $text ) {
		static $dirs = null;
		if ( null === $dirs ) {
			$dirs = array( trailingslashit( wp_normalize_path( WP_CONTENT_DIR ) ) . 'wflogs/' );
			if ( class_exists( 'DoctorX_Hardening_Firewall', false ) && is_callable( array( 'DoctorX_Hardening_Firewall', 'data_dir' ) ) ) {
				$own = (string) DoctorX_Hardening_Firewall::data_dir();
				if ( '' !== $own ) {
					$dirs[] = trailingslashit( wp_normalize_path( $own ) );
				}
			}
		}
		$path = wp_normalize_path( $path );
		foreach ( $dirs as $dir ) {
			if ( 0 === strpos( $path, $dir ) ) {
				return (bool) preg_match( '/\A<\?php[ \t\r\n]++(?:exit|die)[ \t\r\n]*+(?:\([ \t\r\n]*+(?:\'[^\'\n]*\'|"[^"\n]*")?[ \t\r\n]*+\))?[ \t\r\n]*+;/i', $text );
			}
		}
		return false;
	}

	/**
	 * Is a PHP file only an "empty" one (a comment such as "Silence is golden"), as plugins leave in their folders?
	 *
	 * @param string $text The file.
	 * @return bool
	 */
	private static function silent( $text ) {
		$rest = preg_replace( '#/\*.*?\*/|//[^\n]*|\#[^\n]*|<\?php|\?>|\s+#s', '', $text );
		return '' === (string) $rest || 'exit;' === $rest || 'die;' === $rest;
	}

	/* ------------------------------------------------------------------ posts and comments */

	/**
	 * Posts and pages: links and scripts to places known for malware, hidden frames, scripts from other sites.
	 *
	 * @param array $st    The state.
	 * @param float $until Stop by.
	 * @return bool
	 */
	private static function posts( array &$st, $until ) {
		$cur   = array_merge( array( 'off' => 0 ), $st['cur'] );
		$types = array_values( array_unique( array_merge( array_values( get_post_types( array( 'public' => true ) ) ), array( 'wp_block', 'wp_template', 'wp_template_part', 'wp_navigation' ) ) ) );
		while ( true ) {
			if ( microtime( true ) >= $until || ! DoctorX_Hardening_Scan::memory_ok() ) {
				$st['cur'] = $cur;
				return false;
			}
			$q   = new WP_Query(
				array(
					'post_type'              => $types,
					'post_status'            => array( 'publish', 'private', 'future', 'draft', 'pending' ),
					'orderby'                => 'ID',
					'order'                  => 'ASC',
					'posts_per_page'         => 100,
					'offset'                 => (int) $cur['off'],
					'fields'                 => 'ids',
					'no_found_rows'          => true,
					'cache_results'          => false,
					'update_post_meta_cache' => false,
					'update_post_term_cache' => false,
					'ignore_sticky_posts'    => true,
					'lang'                   => '',
				)
			);
			$ids = array_map( 'intval', $q->posts );
			if ( ! $ids ) {
				break;
			}
			$had = array_filter( wp_cache_get_multiple( $ids, 'posts' ) );
			foreach ( $ids as $id ) {
				$post = get_post( $id );
				if ( $post ) {
					self::content( $st, 'posts', $post->post_content, $post->post_type . ' #' . $id . ( '' !== $post->post_title ? ' (' . wp_html_excerpt( $post->post_title, 60, '…' ) . ')' : '' ), true );
				}
				if ( ! isset( $had[ $id ] ) ) {
					wp_cache_delete( $id, 'posts' );
				}
			}
			$cur['off'] += count( $ids );
		}
		/* translators: %d: number of posts */
		self::note( $st, 'posts', 'checked', sprintf( _n( '%d post or page read.', '%d posts and pages read.', (int) $cur['off'], 'doctorx-hardening' ), (int) $cur['off'] ) );
		return true;
	}

	/**
	 * Comments: links to places known for malware, scripts.
	 *
	 * @param array $st    The state.
	 * @param float $until Stop by.
	 * @return bool
	 */
	private static function comments( array &$st, $until ) {
		$cur = array_merge( array( 'off' => 0 ), $st['cur'] );
		while ( true ) {
			if ( microtime( true ) >= $until || ! DoctorX_Hardening_Scan::memory_ok() ) {
				$st['cur'] = $cur;
				return false;
			}
			$list = get_comments(
				array(
					'status'                    => 'all',
					'orderby'                   => 'comment_ID',
					'order'                     => 'ASC',
					'number'                    => 200,
					'offset'                    => (int) $cur['off'],
					'no_found_rows'             => true,
					'update_comment_meta_cache' => false,
					'update_comment_post_cache' => false,
				)
			);
			if ( ! $list ) {
				break;
			}
			foreach ( $list as $c ) {
				self::content( $st, 'comments', $c->comment_content . ' ' . $c->comment_author_url, __( 'Comment', 'doctorx-hardening' ) . ' #' . $c->comment_ID, false );
				wp_cache_delete( $c->comment_ID, 'comment' );
			}
			$cur['off'] += count( $list );
		}
		/* translators: %d: number of comments */
		self::note( $st, 'comments', 'checked', sprintf( _n( '%d comment read (approved and waiting).', '%d comments read (approved and waiting).', (int) $cur['off'], 'doctorx-hardening' ), (int) $cur['off'] ) );
		return true;
	}

	/**
	 * Look at one post or comment, and keep the other sites it links to for Google Safe Browsing.
	 *
	 * @param array  $st     The state.
	 * @param string $check  'posts' or 'comments'.
	 * @param string $html   Its text.
	 * @param string $where  Which one.
	 * @param bool   $strict Scripts from other sites count.
	 */
	private static function content( array &$st, $check, $html, $where, $strict ) {
		$html = (string) $html;
		if ( '' === $html ) {
			return;
		}
		$fix = 'posts' === $check
			? __( 'Open it in the editor and remove what you did not add. If something was added without you, change every administrator\'s password.', 'doctorx-hardening' )
			: __( 'Delete the comment or mark it as spam.', 'doctorx-hardening' );
		foreach ( self::html_problems( $html, $strict ) as $p ) {
			$level = 'comments' === $check && 0 === strpos( $p['kind'], 'bad:' ) ? 'low' : $p['level'];
			self::add( $st, $check, $level, $where, $p['what'], $fix, md5( $html ), '', $p['kind'] );
		}
		$own = self::own_hosts();
		if ( ! isset( $st['hosts']['links'] ) ) {
			$st['hosts']['links'] = array();
		}
		foreach ( self::hosts_in( $html ) as $h ) {
			if ( ! in_array( $h, $own, true ) && ( isset( $st['hosts']['links'][ $h ] ) || count( $st['hosts']['links'] ) < 499 ) ) {
				// With the checks that found it: a check left out of the scan takes its own away (see
				// DoctorX_Hardening_Scan::drop()).
				$by = isset( $st['hosts']['links'][ $h ] ) ? $st['hosts']['links'][ $h ] : array();
				if ( is_array( $by ) ) {
					$by[ $check ]               = 1;
					$st['hosts']['links'][ $h ] = $by;
				}
			}
		}
	}

	/**
	 * Google Safe Browsing (Lookup API v4), only with the owner's own key: the site and the sites its content
	 * links to.
	 *
	 * @param array $st The state.
	 * @return bool
	 */
	private static function gsb( array &$st ) {
		$key = DoctorX_Hardening_Activity_Vault::get( 'scan_gsb' );
		if ( '' === $key ) {
			self::note( $st, 'gsb', 'not', __( 'Not checked: no Google Safe Browsing key is saved. Add your own free key on this screen to check the site and the sites it links to.', 'doctorx-hardening' ) );
			return true;
		}
		if ( ! DoctorX_Hardening_Activity_Forward::may_send() ) {
			self::note( $st, 'gsb', 'not', __( 'Not checked: this website is set up not to send to outside services (DOCTORX_HARDENING_MAY_CONNECT).', 'doctorx-hardening' ) );
			return true;
		}
		$urls = array( home_url( '/' ) );
		foreach ( array_keys( isset( $st['hosts']['links'] ) ? (array) $st['hosts']['links'] : array() ) as $h ) {
			$urls[] = 'http://' . $h . '/';
		}
		$body = array(
			'client'     => array( 'clientId' => 'doctorx-hardening', 'clientVersion' => DOCTORX_HARDENING_VERSION ),
			'threatInfo' => array(
				'threatTypes'      => array( 'MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION' ),
				'platformTypes'    => array( 'ANY_PLATFORM' ),
				'threatEntryTypes' => array( 'URL' ),
				'threatEntries'    => array_map(
					static function ( $u ) {
						return array( 'url' => $u );
					},
					array_slice( $urls, 0, 500 )
				),
			),
		);
		$res  = wp_remote_post(
			'https://safebrowsing.googleapis.com/v4/threatMatches:find?key=' . rawurlencode( $key ),
			array(
				'timeout' => 15,
				'headers' => array( 'Content-Type' => 'application/json' ),
				'body'    => wp_json_encode( $body ),
			)
		);
		$code = is_wp_error( $res ) ? 0 : (int) wp_remote_retrieve_response_code( $res );
		if ( 200 !== $code ) {
			/* translators: %d: HTTP answer code */
			self::note( $st, 'gsb', 'not', 0 === $code ? __( 'Not checked: Google Safe Browsing could not be reached.', 'doctorx-hardening' ) : sprintf( __( 'Not checked: Google Safe Browsing refused the request (answer %d). Check the key.', 'doctorx-hardening' ), $code ) );
			return true;
		}
		$json = json_decode( (string) wp_remote_retrieve_body( $res ), true );
		$own  = home_url( '/' );
		foreach ( isset( $json['matches'] ) && is_array( $json['matches'] ) ? $json['matches'] : array() as $m ) {
			$url  = isset( $m['threat']['url'] ) ? (string) $m['threat']['url'] : '';
			$kind = isset( $m['threatType'] ) ? strtolower( str_replace( '_', ' ', (string) $m['threatType'] ) ) : '';
			if ( $url === $own ) {
				/* translators: %s: kind of threat */
				self::add( $st, 'gsb', 'critical', $url, sprintf( __( 'Google Safe Browsing lists this site (%s). Browsers warn visitors away from it.', 'doctorx-hardening' ), $kind ), __( 'Clean the site first (the other issues here show where), then ask Google for a review in Search Console → Security issues.', 'doctorx-hardening' ), $kind );
			} elseif ( '' !== $url ) {
				/* translators: 1: address, 2: kind of threat */
				self::add( $st, 'gsb', 'high', $url, sprintf( __( 'The content links to %1$s, which Google Safe Browsing lists (%2$s).', 'doctorx-hardening' ), $url, $kind ), __( 'Find the link (search the posts and comments for it) and remove it.', 'doctorx-hardening' ), $kind );
			}
		}
		/* translators: %d: number of addresses */
		self::note( $st, 'gsb', 'checked', sprintf( _n( '%d address asked about at Google Safe Browsing.', '%d addresses asked about at Google Safe Browsing.', count( $body['threatInfo']['threatEntries'] ), 'doctorx-hardening' ), count( $body['threatInfo']['threatEntries'] ) ) );
		return true;
	}

	/* ------------------------------------------------------------------ what the web server shows */

	/**
	 * Full path disclosure: WordPress files that cannot run on their own are asked for, and the answers must not show
	 * the folder the site lives in. rss-functions.php is the file Wordfence asks for; WordPress 6.x and later stop
	 * it quietly, so a widget file (which stops with an error naming its own path where PHP shows errors) is asked
	 * for too.
	 *
	 * @param array $st The state.
	 * @return bool
	 */
	private static function fpd( array &$st ) {
		$files = array();
		foreach ( array( 'rss-functions.php', 'widgets/class-wp-widget-archives.php' ) as $f ) {
			if ( file_exists( ABSPATH . WPINC . '/' . $f ) ) {
				$files[] = $f;
			}
		}
		if ( ! $files ) {
			self::note( $st, 'fpd', 'not', __( 'Not checked: the files used for this check are not in this WordPress version.', 'doctorx-hardening' ) );
			return true;
		}
		$root = rtrim( wp_normalize_path( ABSPATH ), '/' );
		$seen = 0;
		foreach ( $files as $f ) {
			$url = includes_url( $f );
			$res = self::get( $url );
			if ( is_wp_error( $res ) ) {
				continue;
			}
			++$seen;
			$body = (string) wp_remote_retrieve_body( $res );
			if ( '' !== $root && ( false !== strpos( wp_normalize_path( $body ), $root ) || preg_match( '#(?:in|at)\s+(?:<b>)?\s*(?:/[^\s<"]+|[A-Za-z]:\\\\[^\s<"]+)\.php#', $body ) ) ) {
				self::add( $st, 'fpd', 'high', includes_url(), __( 'Asked for a WordPress file directly, the server shows the folder the site lives in.', 'doctorx-hardening' ), __( 'Switch PHP\'s display_errors off (in php.ini or your host\'s PHP settings). WordPress\'s own WP_DEBUG_DISPLAY setting does not cover a file that runs on its own.', 'doctorx-hardening' ), 'shown' );
				break;
			}
		}
		if ( ! $seen ) {
			self::note( $st, 'fpd', 'not', __( 'Not checked: the site did not answer its own request.', 'doctorx-hardening' ) );
		} else {
			/* translators: %d: number of files */
			self::note( $st, 'fpd', 'checked', sprintf( _n( '%d WordPress file was asked for directly.', '%d WordPress files were asked for directly.', $seen, 'doctorx-hardening' ), $seen ) );
		}
		return true;
	}

	/**
	 * Directory listing: the uploads and plugins folders must not show a list of their files.
	 *
	 * @param array $st The state.
	 * @return bool
	 */
	private static function listing( array &$st ) {
		$up   = wp_upload_dir( null, false );
		$urls = array( trailingslashit( $up['baseurl'] ), trailingslashit( plugins_url() ) );
		$seen = 0;
		foreach ( $urls as $url ) {
			$res = self::get( $url );
			if ( is_wp_error( $res ) ) {
				continue;
			}
			++$seen;
			$body = (string) wp_remote_retrieve_body( $res );
			if ( 200 === (int) wp_remote_retrieve_response_code( $res ) && ( false !== stripos( $body, '<title>Index of' ) || preg_match( '/>\s*Parent Directory\s*</i', $body ) ) ) {
				self::add( $st, 'listing', 'high', $url, __( 'The web server shows a list of the files in this folder.', 'doctorx-hardening' ), __( 'Switch directory listing off: on Apache add "Options -Indexes" to the .htaccess file in the site\'s main folder; on nginx remove "autoindex on". Your host can help.', 'doctorx-hardening' ), 'on' );
			}
		}
		if ( ! $seen ) {
			self::note( $st, 'listing', 'not', __( 'Not checked: the site did not answer its own request.', 'doctorx-hardening' ) );
		} else {
			self::note( $st, 'listing', 'checked', __( 'The uploads and plugins folders were asked for.', 'doctorx-hardening' ) );
		}
		return true;
	}

	/**
	 * Files that should not be public: copies of wp-config.php, database dumps, .env files and debug.log in the main
	 * folder and in wp-content. A file found is asked for from the web.
	 *
	 * @param array $st The state.
	 * @return bool
	 */
	private static function public_files( array &$st ) {
		$places = array(
			array( self::root(), site_url( '/' ) ),
			array( trailingslashit( wp_normalize_path( WP_CONTENT_DIR ) ), trailingslashit( content_url() ) ),
		);
		$n      = 0;
		foreach ( $places as $place ) {
			list( $dir, $base ) = $place;
			foreach ( (array) scandir( $dir ) as $name ) {
				$kind = self::public_kind( (string) $name );
				if ( '' === $kind || ! is_file( $dir . $name ) || self::excluded( self::rel( $dir . $name ) ) ) {
					continue;
				}
				++$n;
				$rel  = self::rel( $dir . $name );
				$res  = self::get( $base . rawurlencode( $name ), array( 'headers' => array( 'Range' => 'bytes=0-4095' ), 'limit_response_size' => 8192 ) );
				$code = is_wp_error( $res ) ? 0 : (int) wp_remote_retrieve_response_code( $res );
				$body = is_wp_error( $res ) ? '' : (string) wp_remote_retrieve_body( $res );
				if ( in_array( $code, array( 200, 206 ), true ) && self::looks_like( $kind, $body ) ) {
					$what = array(
						'config' => __( 'A copy of wp-config.php can be downloaded by anyone. It holds the database password and the site\'s keys.', 'doctorx-hardening' ),
						'sql'    => __( 'A database dump can be downloaded by anyone.', 'doctorx-hardening' ),
						'env'    => __( 'A .env file with settings and passwords can be downloaded by anyone.', 'doctorx-hardening' ),
						'log'    => __( 'The debug log can be read by anyone. It shows the site\'s folders and errors.', 'doctorx-hardening' ),
					);
					self::add( $st, 'public', 'log' === $kind ? 'high' : 'critical', $rel, $what[ $kind ], 'log' === $kind ? __( 'Delete the file, or move the log out of the web folder (WP_DEBUG_LOG can name a path outside it).', 'doctorx-hardening' ) : __( 'Delete the file or move it out of the web folder now. Then change the passwords it holds (database, keys).', 'doctorx-hardening' ), 'served', '', 'served' );
				} else {
					self::add( $st, 'public', 'low', $rel, __( 'A file that should not be in the web folder is there. The web server does not hand it out now, but a change of server settings would.', 'doctorx-hardening' ), __( 'Delete it or move it out of the web folder.', 'doctorx-hardening' ), 'present', '', 'present' );
				}
			}
		}
		/* translators: %d: number of files */
		self::note( $st, 'public', 'checked', sprintf( _n( '%d such file found in the main folder and wp-content.', '%d such files found in the main folder and wp-content.', $n, 'doctorx-hardening' ), $n ) );
		return true;
	}

	/**
	 * What kind of file that should not be public a name is.
	 *
	 * @param string $name The file name.
	 * @return string 'config', 'sql', 'env', 'log', or ''.
	 */
	private static function public_kind( $name ) {
		if ( 'wp-config.php' === $name || 'wp-config-sample.php' === $name ) {
			return '';
		}
		if ( preg_match( '/^\.?wp-config(?:\.php)?(?:[._~-]+(?:bak|backup|old|orig|original|save|saved|swp|swo|tmp|temp|txt|copy|dist|\d+)?)+$/i', $name ) ) {
			return 'config';
		}
		if ( preg_match( '/\.sql(?:\.(?:gz|zip|bz2|xz))?$/i', $name ) ) {
			return 'sql';
		}
		if ( preg_match( '/^\.env(?:\.[a-z0-9_-]+)?$/i', $name ) ) {
			return 'env';
		}
		if ( 'debug.log' === strtolower( $name ) ) {
			return 'log';
		}
		return '';
	}

	/**
	 * Is an answer the file itself (not a "not found" page)?
	 *
	 * @param string $kind 'config', 'sql', 'env' or 'log'.
	 * @param string $body The first bytes.
	 * @return bool
	 */
	private static function looks_like( $kind, $body ) {
		if ( '' === $body ) {
			return false;
		}
		switch ( $kind ) {
			case 'config':
				return (bool) preg_match( '/DB_(?:NAME|USER|PASSWORD|HOST)|table_prefix/', $body );
			case 'sql':
				return (bool) preg_match( '/INSERT INTO|CREATE TABLE|DROP TABLE|-- (?:MySQL|MariaDB)|^\x1f\x8b|^PK\x03\x04|^BZh|^\xfd7zXZ/m', $body );
			case 'env':
				return (bool) preg_match( '/^\s*[A-Z_][A-Z0-9_]*\s*=/m', $body ) && false === stripos( $body, '<html' );
			case 'log':
				return (bool) preg_match( '/PHP (?:Fatal|Warning|Notice|Deprecated|Parse)|^\[\d{2}-[A-Za-z]{3}-\d{4}/m', $body );
		}
		return false;
	}
}
