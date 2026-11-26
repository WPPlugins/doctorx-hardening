<?php
/**
 * Log forwarding (Simple History Premium's "Log Forwarding"): every event the record keeps is also sent, as it is
 * written, to the destinations the owner set up and switched on:
 *
 *   - syslog      this server's own system log (openlog/syslog);
 *   - rsyslog     a syslog server over UDP, TCP or TLS, in RFC 5424 format, with an optional token;
 *   - datadog     Datadog's Logs API (every region), with the person (usr.*) and the address (network.client.ip);
 *   - splunk      Splunk's HTTP Event Collector;
 *   - webhook     any address that takes JSON (Zapier, Make, n8n, your own), optionally signed (HMAC-SHA256);
 *   (The WordPress.org edition has no "another MySQL / MariaDB database" destination: it would need a second,
 *   direct database connection outside WordPress's own.)
 *
 * Nothing is sent unless "forward" is switched on AND the destination is switched on AND its connection details are
 * complete, and nothing at all on a website that is set up not to send (DOCTORX_HARDENING_MAY_CONNECT false, or the
 * filter doctorx_hardening_may_connect: a staging copy or a demonstration). Secrets (API keys, tokens, passwords, webhook addresses)
 * are sealed in the vault. Events are collected during the request and sent once it has answered (at shutdown), at
 * most MAX_A_REQUEST per destination and within a few seconds, so a flood of failed sign-ins cannot hold a page.
 *
 * No event is lost without a trace (review 1): what a request cannot send (past the cap, past the time limit, or the
 * destination failed) waits in a backlog. The backlog is a mark per destination ("everything from this event on")
 * kept in its own option and only ever lowered atomically in SQL, so concurrent requests cannot erase it; the events
 * themselves stay in the record's table. A single scheduled job (RETRY_HOOK, which exists only while forwarding is on
 * and something waits) sends the backlog in order, backing off while the destination fails. The backlog is bounded
 * (BACKLOG_MAX events per destination): past it the oldest are dropped, and every drop is counted on the destination
 * (status "dropped", shown on the screen and by WP-CLI) and recorded in the activity record once a day. Each
 * destination's last success and last error are kept; a failure is recorded once a day per destination.
 *
 * The same formats (JSON Lines, logfmt, RFC 5424) are offered for the daily log file.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Activity_Forward {

	const STATUS        = 'doctorx_hardening_activity_forward_status';
	const MAX_A_REQUEST = 50;
	/** The backlog's mark of a destination: option name prefix + destination id ("Y-m-d H:i:s#<20-digit id>"). */
	const MARK = 'doctorx_hardening_activity_fwd_mark_';
	/** The one scheduled job that sends backlogs (scheduled only while forwarding is on and something waits). */
	const RETRY_HOOK = 'doctorx_hardening_activity_forward_retry';
	/** At most this many events wait per destination; older ones are dropped (and counted). */
	const BACKLOG_MAX = 5000;
	/**
	 * Events dated in the past by hand sort before a backlog's mark, so they wait apart: one option each, named
	 * prefix + destination id + "#" + the event's 20-digit number (review 2). At most LATE_MAX per destination.
	 */
	const LATE     = 'doctorx_hardening_activity_fwd_late_';
	const LATE_MAX = 500;
	/** Seconds a request may spend sending at its end (the rest waits in the backlog). */
	const SECONDS_A_REQUEST = 8;
	/** IANA's documentation enterprise number (RFC 5612): the structured-data id of our fields in RFC 5424 lines. */
	const SD_ID = 'drx@32473';

	/** @var object[] Events waiting to be sent at the end of the request. */
	private static $queue = array();

	/** @return int Events (or alerts) waiting to be sent in this request. */
	public static function pending() {
		return count( self::$queue );
	}

	/** @var bool The shutdown hook is in place. */
	private static $hooked = false;

	/** @return array<string,string> The kinds of destination. */
	public static function types() {
		return array(
			'syslog'  => __( 'This server\'s system log (syslog)', 'doctorx-hardening' ),
			'rsyslog' => __( 'A syslog server (UDP, TCP or TLS)', 'doctorx-hardening' ),
			'datadog' => __( 'Datadog', 'doctorx-hardening' ),
			'splunk'  => __( 'Splunk (HTTP Event Collector)', 'doctorx-hardening' ),
			'webhook' => __( 'A webhook (JSON)', 'doctorx-hardening' ),
		);
	}

	/** @return array<string,string> Datadog's sites (regions) and their log intake hosts. */
	public static function datadog_sites() {
		return array(
			'us1'     => 'http-intake.logs.datadoghq.com',
			'us3'     => 'http-intake.logs.us3.datadoghq.com',
			'us5'     => 'http-intake.logs.us5.datadoghq.com',
			'eu1'     => 'http-intake.logs.datadoghq.eu',
			'ap1'     => 'http-intake.logs.ap1.datadoghq.com',
			'ap2'     => 'http-intake.logs.ap2.datadoghq.com',
			'us1-fed' => 'http-intake.logs.ddog-gov.com',
		);
	}

	/** @return string[] The secrets each kind keeps in the vault. */
	public static function secret_fields( $type ) {
		$map = array(
			'rsyslog' => array( 'token' ),
			'datadog' => array( 'api_key' ),
			'splunk'  => array( 'token' ),
			'webhook' => array( 'url', 'signing_secret' ),
		);
		return isset( $map[ $type ] ) ? $map[ $type ] : array();
	}

	/**
	 * Hooked only while forwarding is on.
	 *
	 * @param array $s Settings.
	 */
	public static function init( array $s ) {
		// queue() is called by the record itself, and it adds the shutdown hook on first use. The backlog's job is
		// listened to only while forwarding is on (a job left from before simply finds no listener and is gone).
		if ( ! empty( $s['forward'] ) ) {
			add_action( self::RETRY_HOOK, array( __CLASS__, 'retry' ) );
		}
	}

	/**
	 * May this website send anything out? Not when it is set up not to (a staging copy, a demonstration): the line
	 * define( 'DOCTORX_HARDENING_MAY_CONNECT', false ) in wp-config.php, or the filter doctorx_hardening_may_connect
	 * (WordPress.org edition: this plugin's own names). Alerts and forwarding then send nothing (the server's own system log is still written).
	 *
	 * @return bool
	 */
	public static function may_send() {
		// (0.6.2) Read as DoctorX Mailer reads it: words are lower-cased and looked at, anything else is true or false
		// (another plugin's filter answer can be a list, which cannot be made into words).
		$yes = static function ( $v ) {
			if ( is_string( $v ) ) {
				return ! in_array( strtolower( trim( $v ) ), array( '', '0', 'false', 'off', 'no' ), true );
			}
			return (bool) $v;
		};
		$may = defined( 'DOCTORX_HARDENING_MAY_CONNECT' ) ? $yes( constant( 'DOCTORX_HARDENING_MAY_CONNECT' ) ) : true;
		/**
		 * May this website send anything to outside services (alerts, forwarding, address lookups, Cloudflare)?
		 *
		 * @param bool $may False on a copy of a site that must not send (a staging copy, a demonstration).
		 */
		return $yes( apply_filters( 'doctorx_hardening_may_connect', $may ) );
	}

	/** @return string What a destination says when the website may not send. */
	public static function off_text() {
		return __( 'This website is set up not to send (DOCTORX_HARDENING_MAY_CONNECT): nothing was sent.', 'doctorx-hardening' );
	}

	/**
	 * May an owner-entered host be reached? Refused: addresses of this server itself (loopback, except for the
	 * database kind), link-local addresses (cloud metadata services such as 169.254.169.254), unspecified, multicast
	 * and broadcast addresses, whatever name points at them. Private network addresses (a log server in the office)
	 * are allowed. The filter doctorx_hardening_activity_allow_host lets code allow a refused address.
	 *
	 * @param string $host Host name or address.
	 * @param string $kind Destination kind (webhook, splunk, datadog, rsyslog, db, slack, ...).
	 * @return string '' when allowed, else why not.
	 */
	public static function host_refused( $host, $kind ) {
		$v = self::vet( $host, $kind );
		return $v[0];
	}

	/**
	 * Check a destination's host and find the addresses to connect to. The name is looked up once, here; the
	 * connection is then made to one of these checked addresses (HTTP through curl: CURLOPT_RESOLVE, syslog: the
	 * address itself, with the name kept for TLS), so a name that changes its answer between the check and the
	 * connection (DNS rebinding) cannot lead to a refused address (review 2).
	 *
	 * @param string $host Host name or address.
	 * @param string $kind Destination kind.
	 * @return array{0:string,1:string[]} Why it is refused ('' = allowed), and the checked addresses (empty for the
	 *                                    database on "localhost", or when the name cannot be found here).
	 */
	public static function vet( $host, $kind ) {
		$host = strtolower( trim( (string) $host, " \t\n\r\0\x0B[]" ) );
		if ( '' === $host ) {
			return array( __( 'The server is missing.', 'doctorx-hardening' ), array() );
		}
		if ( 'db' === $kind && 'localhost' === $host ) {
			return array( '', array() ); // A database on this server, through its socket.
		}
		$ips = filter_var( $host, FILTER_VALIDATE_IP ) ? array( $host ) : self::resolve( $host );
		foreach ( $ips as $ip ) {
			$why = self::ip_class( $ip, $kind );
			/**
			 * Allow a destination address the plugin refuses (this server, link-local, ...).
			 *
			 * @param bool   $allow False.
			 * @param string $ip    The address.
			 * @param string $host  The host as entered.
			 * @param string $kind  The destination kind.
			 */
			if ( '' !== $why && ! apply_filters( 'doctorx_hardening_activity_allow_host', false, $ip, $host, $kind ) ) {
				/* translators: 1: host, 2: kind of address */
				return array( sprintf( __( '%1$s is %2$s: such a destination is not allowed.', 'doctorx-hardening' ), $host, $why ), array() );
			}
		}
		return array( '', $ips );
	}

	/**
	 * The addresses of a host name (A and AAAA), asked once.
	 *
	 * @param string $host Host name.
	 * @return string[]
	 */
	private static function resolve( $host ) {
		/**
		 * The addresses of a destination's host name (tests answer it themselves).
		 *
		 * @param string[]|null $ips  Null: ask the system's resolver.
		 * @param string        $host Host name.
		 */
		$ans = apply_filters( 'doctorx_hardening_activity_resolve', null, $host );
		if ( null === $ans ) {
			$ans = array();
			$v4  = @gethostbynamel( $host ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			if ( is_array( $v4 ) ) {
				$ans = $v4;
			}
			if ( function_exists( 'dns_get_record' ) && false !== strpos( $host, '.' ) && ! preg_match( '/^[0-9.]+$/', $host ) ) {
				$v6 = @dns_get_record( $host, DNS_AAAA ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
				foreach ( is_array( $v6 ) ? $v6 : array() as $r ) {
					if ( ! empty( $r['ipv6'] ) ) {
						$ans[] = $r['ipv6'];
					}
				}
			}
		}
		return array_values( array_filter( (array) $ans, static function ( $ip ) {
			return (bool) filter_var( $ip, FILTER_VALIDATE_IP );
		} ) );
	}

	/** @return string The address to connect to: the first IPv4 one, else the first. */
	private static function pick( array $ips ) {
		foreach ( $ips as $ip ) {
			if ( false === strpos( $ip, ':' ) ) {
				return $ip;
			}
		}
		return (string) reset( $ips );
	}

	/** @return string What a send says when its host name cannot be found from this server. */
	private static function not_found( $host ) {
		/* translators: %s: host name */
		return sprintf( __( '%s cannot be found from this server.', 'doctorx-hardening' ), $host );
	}

	/**
	 * The CA certificates TLS connections are checked against (syslog over TLS, the database with TLS): WordPress's
	 * own bundle unless code names another file (an office's own CA, for example).
	 *
	 * @return string
	 */
	public static function ca_file() {
		/**
		 * The CA file TLS connections of the forwarding are verified with.
		 *
		 * @param string $file Default: wp-includes/certificates/ca-bundle.crt.
		 */
		return (string) apply_filters( 'doctorx_hardening_activity_ca_file', ABSPATH . WPINC . '/certificates/ca-bundle.crt' );
	}

	/** @return string '' or what kind of refused address it is. */
	private static function ip_class( $ip, $kind ) {
		$bin = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		if ( false === $bin ) {
			return '';
		}
		if ( 16 === strlen( $bin ) && ( 0 === strncmp( $bin, str_repeat( "\0", 10 ) . "\xff\xff", 12 ) || 0 === strncmp( $bin, "\x00\x64\xff\x9b" . str_repeat( "\0", 8 ), 12 ) || 0 === strncmp( $bin, "\x00\x64\xff\x9b\x00\x01", 6 ) || 0 === strncmp( $bin, str_repeat( "\0", 8 ) . "\xff\xff\0\0", 12 ) || ( 0 === strncmp( $bin, str_repeat( "\0", 12 ), 12 ) && ord( $bin[12] ) ) ) ) {
			// IPv4 written as IPv6 (::ffff:a.b.c.d, ::ffff:0:a.b.c.d, the old ::a.b.c.d), or through NAT64 (64:ff9b::a.b.c.d,
			// and the local 64:ff9b:1::/48).
			$bin = substr( $bin, 12 );
		} elseif ( 16 === strlen( $bin ) && 0 === strncmp( $bin, "\x20\x02", 2 ) ) {
			$bin = substr( $bin, 2, 4 ); // 6to4 (2002:aabb:ccdd::) goes to the IPv4 address it carries.
		}
		/* The cloud metadata services that are not link-local: Alibaba (100.100.100.200), Azure (168.63.129.16), AWS over IPv6 (fd00:ec2::254). */
		if ( in_array( $bin, array( inet_pton( '100.100.100.200' ), inet_pton( '168.63.129.16' ), inet_pton( 'fd00:ec2::254' ) ), true ) ) {
			return __( 'a cloud metadata service', 'doctorx-hardening' );
		}
		$b = array_values( unpack( 'C*', $bin ) );
		if ( 4 === count( $b ) ) {
			if ( 127 === $b[0] ) {
				return 'db' === $kind ? '' : __( 'this server itself', 'doctorx-hardening' );
			}
			if ( 169 === $b[0] && 254 === $b[1] ) {
				return __( 'a link-local address (such as a cloud metadata service)', 'doctorx-hardening' );
			}
			if ( 0 === $b[0] || $b[0] >= 224 ) {
				return __( 'an address no destination has', 'doctorx-hardening' );
			}
			return '';
		}
		if ( str_repeat( "\0", 15 ) . "\x01" === $bin ) {
			return 'db' === $kind ? '' : __( 'this server itself', 'doctorx-hardening' );
		}
		if ( str_repeat( "\0", 16 ) === $bin || 0xff === $b[0] ) {
			return __( 'an address no destination has', 'doctorx-hardening' );
		}
		if ( 0xfe === $b[0] && 0x80 === ( $b[1] & 0xc0 ) ) {
			return __( 'a link-local address (such as a cloud metadata service)', 'doctorx-hardening' );
		}
		return '';
	}

	/**
	 * Take an event for every switched-on destination.
	 *
	 * @param object $row The event as kept.
	 */
	public static function queue( $row ) {
		self::$queue[] = $row;
		if ( ! self::$hooked ) {
			self::$hooked = true;
			add_action( 'shutdown', array( __CLASS__, 'flush' ), 9999 );
		}
	}

	/** @return array The destinations that are switched on and complete. */
	public static function active() {
		$s   = DoctorX_Hardening_Activity::settings();
		$out = array();
		if ( empty( $s['forward'] ) ) {
			return $out;
		}
		foreach ( (array) $s['forward_dest'] as $id => $d ) {
			if ( is_array( $d ) && ! empty( $d['on'] ) && isset( $d['type'] ) && isset( self::types()[ $d['type'] ] ) ) {
				$out[ (string) $id ] = $d;
			}
		}
		return $out;
	}

	/**
	 * Send what was collected (at the end of the request; tests call it directly). What cannot be sent now (past the
	 * cap or the time limit, a destination that fails or already has a backlog) goes to the destination's backlog.
	 * Events recorded while sending (a failure) are taken in the next round, so they are not left behind.
	 */
	public static function flush() {
		if ( ! self::$queue ) {
			return;
		}
		$dests = self::active();
		if ( ! $dests ) {
			self::$queue = array();
			return;
		}
		self::let_the_visitor_go();
		$until = microtime( true ) + (float) apply_filters( 'doctorx_hardening_activity_forward_seconds', self::SECONDS_A_REQUEST );
		for ( $round = 0; $round < 3 && self::$queue; $round++ ) {
			$rows        = self::unique_rows( self::$queue );
			self::$queue = array();
			$may         = self::may_send();
			$marks       = self::marks( array_keys( $dests ) );
			foreach ( $dests as $id => $d ) {
				$id = (string) $id;
				if ( ! $may && 'syslog' !== $d['type'] ) {
					self::note( $id, array( 'fail_at' => time(), 'error' => self::off_text() ) );
					continue; // A copy of a site that must not send: nothing is sent and nothing waits.
				}
				$send = array();
				$late = array();
				foreach ( $rows as $r ) {
					if ( self::backfilled( $r ) ) {
						continue; // Events made from the past by "backfill" describe the past: they are not forwarded.
					}
					if ( isset( $marks[ $id ] ) || count( $send ) >= self::MAX_A_REQUEST || microtime( true ) > $until ) {
						$late[] = $r;
					} else {
						$send[] = $r;
					}
				}
				if ( $send ) {
					$err = self::send( $id, $d, $send );
					if ( true === $err ) {
						self::note( $id, array( 'ok_at' => time() ), count( $send ) );
					} else {
						$late = array_merge( $send, $late );
						self::failed( $id, $d, $err );
					}
				}
				if ( $late ) {
					self::wait( $id, $late );
				}
			}
		}
		self::$queue = array();
	}

	/** @return object[] Rows by id, each once (a failed sign-in counted again is the same event with a new count). */
	private static function unique_rows( array $rows ) {
		$out = array();
		foreach ( $rows as $r ) {
			$out[ (int) $r->id ] = $r;
		}
		return array_values( $out );
	}

	/** @return bool Made by backfill (from posts and users already there). */
	private static function backfilled( $r ) {
		return false !== strpos( (string) $r->context, '"_backfilled_event":1' );
	}

	/** @return bool Dated in the past by hand: it would sort before a backlog's mark, so it cannot wait in one. */
	private static function backdated( $r ) {
		return false !== strpos( (string) $r->context, '"_backdated":1' );
	}

	/**
	 * Put events in a destination's backlog: lower its mark to the earliest of them (atomically: a lower mark another
	 * request set stays), and make sure the job that sends backlogs is scheduled. Events dated in the past by hand
	 * sort before the mark: they wait apart (one option each, so concurrent requests cannot erase one another's),
	 * at most LATE_MAX per destination; past that they are counted as dropped and recorded.
	 *
	 * @param string   $id   Destination.
	 * @param object[] $rows Events.
	 */
	private static function wait( $id, array $rows ) {
		global $wpdb;
		$low     = null;
		$dropped = 0;
		$late    = array();
		foreach ( $rows as $r ) {
			if ( self::backdated( $r ) ) {
				$late[] = (int) $r->id;
				continue;
			}
			$m = self::mark_of( $r );
			if ( null === $low || strcmp( $m, $low ) < 0 ) {
				$low = $m;
			}
		}
		if ( null !== $low ) {
			// One statement: the mark is set, or lowered, never raised (another request's lower mark stays).
			$wpdb->query( $wpdb->prepare( "INSERT INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'off') ON DUPLICATE KEY UPDATE option_value = IF( STRCMP( VALUES(option_value), option_value ) < 0, VALUES(option_value), option_value )", self::MARK . $id, $low ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			wp_cache_delete( self::MARK . $id, 'options' );
			self::schedule( 60 );
		}
		if ( $late ) {
			$have = self::late_count( $id );
			foreach ( $late as $eid ) {
				if ( $have >= self::LATE_MAX ) {
					++$dropped;
					continue;
				}
				$have += (int) $wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'off')", self::LATE . $id . '#' . sprintf( '%020d', $eid ), (string) $eid ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			}
			self::schedule( 60 );
		}
		if ( $dropped ) {
			self::dropped( $id, $dropped );
		}
	}

	/** @return int Events dated in the past that wait apart for a destination. */
	private static function late_count( $id ) {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like( self::LATE . $id . '#' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}

	/** @return int[] The first of them (by event number). */
	private static function late_ids( $id, $limit ) {
		global $wpdb;
		return array_map( 'intval', (array) $wpdb->get_col( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name LIKE %s ORDER BY option_name LIMIT %d", $wpdb->esc_like( self::LATE . $id . '#' ) . '%', (int) $limit ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}

	/**
	 * Does anything wait for any of these destinations (a backlog mark, or events dated in the past)?
	 *
	 * @param string[] $ids Destinations.
	 * @return bool
	 */
	public static function waits( array $ids ) {
		if ( ! $ids ) {
			return false;
		}
		if ( self::marks( $ids ) ) {
			return true;
		}
		foreach ( $ids as $id ) {
			if ( self::late_count( (string) $id ) ) {
				return true;
			}
		}
		return false;
	}

	/** @return string The sort key of an event: last date, then id. */
	private static function mark_of( $r ) {
		return (string) $r->last_at . '#' . sprintf( '%020d', (int) $r->id );
	}

	/**
	 * The backlog marks of destinations, read straight from the table (never from a cache: other requests change them).
	 *
	 * @param string[] $ids Destinations.
	 * @return array id => mark
	 */
	public static function marks( array $ids ) {
		global $wpdb;
		if ( ! $ids ) {
			return array();
		}
		$names = array();
		foreach ( $ids as $id ) {
			$names[] = self::MARK . $id;
		}
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT option_name, option_value FROM {$wpdb->options} WHERE option_name IN (" . implode( ',', array_fill( 0, count( $names ), '%s' ) ) . ')', $names ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$out  = array();
		foreach ( (array) $rows as $r ) {
			$out[ substr( $r->option_name, strlen( self::MARK ) ) ] = (string) $r->option_value;
		}
		return $out;
	}

	/** Schedule the backlog job (one at a time). */
	private static function schedule( $in ) {
		if ( ! wp_next_scheduled( self::RETRY_HOOK ) ) {
			wp_schedule_single_event( time() + max( 30, (int) $in ), self::RETRY_HOOK );
		}
	}

	/**
	 * Keep a destination's status (re-read just before it is written, so what other requests wrote stays).
	 *
	 * @param string $id   Destination.
	 * @param array  $set  Fields to set.
	 * @param int    $sent Events sent now.
	 * @param int    $drop Events dropped now.
	 * @return array The destination's status.
	 */
	private static function note( $id, array $set, $sent = 0, $drop = 0 ) {
		wp_cache_delete( self::STATUS, 'options' );
		$all = self::status();
		$st  = isset( $all[ $id ] ) && is_array( $all[ $id ] ) ? $all[ $id ] : array();
		$st  = array_merge( $st, $set );
		if ( $sent ) {
			$st['sent'] = ( isset( $st['sent'] ) ? (int) $st['sent'] : 0 ) + (int) $sent;
		}
		if ( $drop ) {
			$st['dropped']    = ( isset( $st['dropped'] ) ? (int) $st['dropped'] : 0 ) + (int) $drop;
			$st['dropped_at'] = time();
			$st['untold']     = ( isset( $st['untold'] ) ? (int) $st['untold'] : 0 ) + (int) $drop;
		}
		$all[ $id ] = $st;
		update_option( self::STATUS, $all, false );
		return $st;
	}

	/** A destination failed: keep why, and record it once a day. */
	private static function failed( $id, array $d, $err ) {
		$st  = self::note( $id, array( 'fail_at' => time(), 'error' => mb_substr( (string) $err, 0, 300 ) ) );
		$day = wp_date( 'Y-m-d' );
		if ( ! isset( $st['told'] ) || $st['told'] !== $day ) {
			self::note( $id, array( 'told' => $day ) );
			DoctorX_Hardening_Activity::log( DoctorX_Hardening_Activity::OWN, 'forward_destination_failed', 'warning', array( 'destination' => self::name( $id, $d ), 'error' => (string) $st['error'], '_initiator' => 'wp' ) );
		}
	}

	/** Events were dropped: count them on the destination, and record it (at most once a day per destination). */
	private static function dropped( $id, $n ) {
		$st  = self::note( $id, array(), 0, (int) $n );
		$day = wp_date( 'Y-m-d' );
		if ( ! isset( $st['told_drop'] ) || $st['told_drop'] !== $day ) {
			$untold = isset( $st['untold'] ) ? (int) $st['untold'] : (int) $n;
			self::note( $id, array( 'told_drop' => $day, 'untold' => 0 ) );
			$all = DoctorX_Hardening_Activity::settings()['forward_dest'];
			DoctorX_Hardening_Activity::log( DoctorX_Hardening_Activity::OWN, 'forward_events_dropped', 'warning', array( 'destination' => self::name( $id, isset( $all[ $id ] ) && is_array( $all[ $id ] ) ? $all[ $id ] : array() ), 'num_rows' => $untold, '_initiator' => 'wp' ) );
		}
	}

	/** @return string A destination's name. */
	private static function name( $id, array $d ) {
		return ! empty( $d['label'] ) ? (string) $d['label'] : ( isset( $d['name'] ) ? (string) $d['name'] : (string) $id );
	}

	/**
	 * The backlog job: for each destination with a mark, send the waiting events in order (50 at a time, for at most
	 * about 20 seconds), move the mark on after each batch that went, and remove it when nothing waits. Events dated
	 * in the past by hand, which wait apart, go first. A destination that fails is tried again later (1, 2, 4 ... up
	 * to 60 minutes). Past BACKLOG_MAX waiting events, the oldest are dropped and counted. Scheduled again only while
	 * something waits and forwarding is on.
	 */
	public static function retry() {
		global $wpdb;
		$s = DoctorX_Hardening_Activity::settings();
		if ( empty( $s['forward'] ) ) {
			wp_clear_scheduled_hook( self::RETRY_HOOK );
			return;
		}
		$dests = self::active();
		$marks = self::marks( array_keys( $dests ) );
		$table = DoctorX_Hardening_Activity::table();
		$until = microtime( true ) + (float) apply_filters( 'doctorx_hardening_activity_forward_retry_seconds', 20 );
		$again = 0;
		// Destinations switched off keep what waits for them (bounded) until switched on again or removed.
		foreach ( $dests as $id => $d ) {
			$id   = (string) $id;
			$mark = isset( $marks[ $id ] ) ? $marks[ $id ] : null;
			if ( null === $mark && ! self::late_count( $id ) ) {
				continue;
			}
			if ( ! self::may_send() && 'syslog' !== $d['type'] ) {
				self::note( $id, array( 'fail_at' => time(), 'error' => self::off_text() ) );
				continue;
			}
			$st = self::status();
			$st = isset( $st[ $id ] ) ? (array) $st[ $id ] : array();
			if ( ! empty( $st['retry_at'] ) && (int) $st['retry_at'] > time() ) {
				$again = $again ? min( $again, (int) $st['retry_at'] - time() ) : (int) $st['retry_at'] - time();
				continue;
			}
			$backoff = static function ( $err ) use ( $id, $d, $st, &$again ) {
				$fails = isset( $st['fails'] ) ? (int) $st['fails'] + 1 : 1;
				$wait  = (int) min( HOUR_IN_SECONDS, MINUTE_IN_SECONDS * pow( 2, min( 6, $fails - 1 ) ) );
				self::note( $id, array( 'fails' => $fails, 'retry_at' => time() + $wait ) );
				self::failed( $id, $d, $err );
				$again = $again ? min( $again, $wait ) : $wait;
			};
			// Events dated in the past by hand, first (they wait apart from the mark).
			$failed = false;
			while ( microtime( true ) < $until ) {
				$late = self::late_ids( $id, self::MAX_A_REQUEST );
				if ( ! $late ) {
					break;
				}
				$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i WHERE id IN (' . implode( ',', array_fill( 0, count( $late ), '%d' ) ) . ') ORDER BY id', array_merge( array( $table ), array_map( 'intval', $late ) ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
				$send = array_values( array_filter( (array) $rows, static function ( $r ) {
					return ! DoctorX_Hardening_Activity_Forward::is_backfilled( $r );
				} ) );
				$err  = $send ? self::send( $id, $d, $send ) : true; // Events purged meanwhile are simply gone.
				if ( true !== $err ) {
					$backoff( $err );
					$failed = true;
					break;
				}
				self::note( $id, array( 'ok_at' => time(), 'retry_at' => 0, 'fails' => 0 ), count( $send ) );
				$names = array();
				foreach ( $late as $eid ) {
					$names[] = self::LATE . $id . '#' . sprintf( '%020d', $eid );
				}
				$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name IN (" . implode( ',', array_fill( 0, count( $names ), '%s' ) ) . ')', $names ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			}
			if ( $failed || null === $mark ) {
				if ( ! $failed && microtime( true ) >= $until ) {
					$again = $again ? min( $again, 60 ) : 60;
				}
				continue;
			}
			list( $at, $from ) = explode( '#', $mark . '#0' );
			$from = (int) $from;
			// Bounded: past BACKLOG_MAX waiting events, the oldest go (counted and recorded).
			$waiting = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE ( last_at > %s OR ( last_at = %s AND id >= %d ) )', $table, $at, $at, $from ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			if ( $waiting > self::BACKLOG_MAX ) {
				$cut = $wpdb->get_row( $wpdb->prepare( 'SELECT last_at, id FROM %i WHERE ( last_at > %s OR ( last_at = %s AND id >= %d ) ) ORDER BY last_at, id LIMIT 1 OFFSET %d', $table, $at, $at, $from, $waiting - self::BACKLOG_MAX ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
				if ( $cut && self::move_mark( $id, $mark, self::mark_of( $cut ) ) ) {
					self::dropped( $id, $waiting - self::BACKLOG_MAX );
					$mark = self::mark_of( $cut );
					list( $at, $from ) = explode( '#', $mark );
					$from = (int) $from;
				}
			}
			while ( microtime( true ) < $until ) {
				$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i WHERE ( last_at > %s OR ( last_at = %s AND id >= %d ) ) ORDER BY last_at, id LIMIT %d', $table, $at, $at, $from, self::MAX_A_REQUEST ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
				if ( ! $rows ) {
					// Nothing waits: the mark goes (unless another request lowered it meanwhile).
					$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name = %s AND option_value = %s", self::MARK . $id, $mark ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
					wp_cache_delete( self::MARK . $id, 'options' );
					self::note( $id, array( 'retry_at' => 0, 'fails' => 0 ) );
					break;
				}
				$last = end( $rows );
				$next = $last->last_at . '#' . sprintf( '%020d', (int) $last->id + 1 );
				$send = array_values( array_filter( $rows, static function ( $r ) {
					return ! DoctorX_Hardening_Activity_Forward::is_backfilled( $r );
				} ) );
				$err  = $send ? self::send( $id, $d, $send ) : true;
				if ( true !== $err ) {
					$backoff( $err );
					break;
				}
				self::note( $id, array( 'ok_at' => time(), 'retry_at' => 0, 'fails' => 0 ), count( $send ) );
				if ( ! self::move_mark( $id, $mark, $next ) ) {
					break; // Another request lowered the mark: the next run starts from there.
				}
				$mark = $next;
				$from = (int) $last->id + 1;
				$at   = $last->last_at;
			}
			if ( microtime( true ) >= $until ) {
				$again = $again ? min( $again, 60 ) : 60;
			}
		}
		// Events recorded during this run (a failure) are sent at its end by flush() (or wait in a backlog).
		wp_clear_scheduled_hook( self::RETRY_HOOK ); // At most one job, and none when nothing waits.
		if ( self::waits( array_keys( $dests ) ) ) { // Destinations switched off keep their backlog without a job.
			wp_schedule_single_event( time() + max( 30, $again ? $again : 60 ), self::RETRY_HOOK );
		}
	}

	/** @return bool Made by backfill (public for the retry filter). */
	public static function is_backfilled( $r ) {
		return self::backfilled( $r );
	}

	/** Move a mark on (only if nobody changed it since it was read). @return bool */
	private static function move_mark( $id, $old, $new ) {
		global $wpdb;
		$n = $wpdb->query( $wpdb->prepare( "UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND option_value = %s", $new, self::MARK . $id, $old ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		wp_cache_delete( self::MARK . $id, 'options' );
		return 1 === (int) $n;
	}

	/**
	 * How many events wait for a destination (for the screen and WP-CLI).
	 *
	 * @param string $id Destination.
	 * @return int
	 */
	public static function waiting( $id ) {
		global $wpdb;
		$m    = self::marks( array( (string) $id ) );
		$late = self::late_count( (string) $id );
		if ( ! isset( $m[ $id ] ) ) {
			return $late;
		}
		list( $at, $from ) = explode( '#', $m[ $id ] . '#0' );
		return $late + (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE ( last_at > %s OR ( last_at = %s AND id >= %d ) )', DoctorX_Hardening_Activity::table(), $at, $at, (int) $from ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}

	/**
	 * Forget a destination's backlog (it was removed), and the job when no backlog is left or forwarding is off.
	 *
	 * @param string|null $id Destination, or null for none.
	 */
	public static function forget( $id = null ) {
		global $wpdb;
		if ( null !== $id ) {
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name = %s OR option_name LIKE %s", self::MARK . $id, $wpdb->esc_like( self::LATE . $id . '#' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			wp_cache_delete( self::MARK . $id, 'options' );
		}
		$s = DoctorX_Hardening_Activity::settings();
		if ( empty( $s['forward'] ) || ! self::waits( array_keys( (array) $s['forward_dest'] ) ) ) {
			wp_clear_scheduled_hook( self::RETRY_HOOK );
		}
	}

	/** When PHP-FPM serves the request, answer the visitor first, then send. */
	public static function let_the_visitor_go() {
		static $done = false;
		if ( $done || ( defined( 'WP_CLI' ) && WP_CLI ) || 'cli' === PHP_SAPI || ! function_exists( 'fastcgi_finish_request' ) ) {
			return;
		}
		$done = true;
		fastcgi_finish_request();
	}

	/**
	 * Send events to one destination.
	 *
	 * @param string   $id   Destination id (its secrets are named after it).
	 * @param array    $d    Its settings.
	 * @param object[] $rows Events.
	 * @return true|string True, or what went wrong.
	 */
	public static function send( $id, array $d, array $rows ) {
		$sec = static function ( $field ) use ( $id ) {
			return DoctorX_Hardening_Activity_Vault::get( 'forward:' . $id . ':' . $field );
		};
		switch ( $d['type'] ) {
			case 'syslog':
				foreach ( $rows as $r ) {
					$line = self::format( $r, 'logfmt' );
					/**
					 * Write a line to the server's system log yourself (return true), instead of PHP's syslog().
					 *
					 * @param bool|null $done   Null: write it with syslog().
					 * @param string    $line   The line.
					 * @param int       $prio   Syslog priority.
					 * @param array     $d      The destination.
					 */
					if ( null === apply_filters( 'doctorx_hardening_activity_syslog_write', null, $line, self::severity( $r->level ), $d ) ) {
						$fac = self::facility( isset( $d['facility'] ) ? $d['facility'] : 'user' );
						openlog( '' !== (string) ( isset( $d['ident'] ) ? $d['ident'] : '' ) ? (string) $d['ident'] : 'wordpress', LOG_PID | LOG_NDELAY, $fac );
						syslog( self::severity( $r->level ), $line );
						closelog();
					}
				}
				return true;
			case 'rsyslog':
				return self::send_syslog( $d, $rows, $sec( 'token' ) );
			case 'datadog':
				$key = $sec( 'api_key' );
				if ( '' === $key ) {
					return __( 'No API key is kept (or it does not open on this site).', 'doctorx-hardening' );
				}
				$sites = self::datadog_sites();
				$host  = isset( $d['region'], $sites[ $d['region'] ] ) ? $sites[ $d['region'] ] : $sites['us1'];
				$body  = array();
				foreach ( $rows as $r ) {
					$e      = self::event( $r );
					$body[] = array(
						'ddsource' => 'wordpress',
						'ddtags'   => trim( 'source:doctorx-hardening,logger:' . $r->logger . ( ! empty( $d['tags'] ) ? ',' . preg_replace( '/[^a-zA-Z0-9_:.,\/-]/', '', (string) $d['tags'] ) : '' ), ',' ),
						'hostname' => (string) wp_parse_url( home_url(), PHP_URL_HOST ),
						'service'  => ! empty( $d['service'] ) ? (string) $d['service'] : 'wordpress',
						'status'   => $r->level,
						'message'  => $e['message'],
						'usr'      => array( 'id' => (string) $e['user']['id'], 'name' => $e['user']['login'], 'email' => $e['user']['email'] ),
						'network'  => array( 'client' => array( 'ip' => $e['ip'] ) ),
						'evt'      => array( 'name' => $r->logger . '/' . $r->message_key, 'outcome' => $r->level ),
						'drx'      => $e,
					);
				}
				return self::http( 'https://' . $host . '/api/v2/logs', $body, array( 'DD-API-KEY' => $key ) );
			case 'splunk':
				$token = $sec( 'token' );
				$url   = isset( $d['url'] ) ? (string) $d['url'] : '';
				if ( '' === $token || ! DoctorX_Hardening_Activity_Forward::valid_url( $url ) ) {
					return __( 'The address or the token is missing.', 'doctorx-hardening' );
				}
				$lines = '';
				foreach ( $rows as $r ) {
					$ev = array(
						'time'       => strtotime( $r->last_at . ' UTC' ),
						'host'       => (string) wp_parse_url( home_url(), PHP_URL_HOST ),
						'source'     => 'doctorx-hardening',
						'sourcetype' => ! empty( $d['sourcetype'] ) ? (string) $d['sourcetype'] : '_json',
						'event'      => self::event( $r ),
					);
					if ( ! empty( $d['index'] ) ) {
						$ev['index'] = (string) $d['index'];
					}
					$lines .= wp_json_encode( $ev, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR ) . "\n";
				}
				return self::http( rtrim( $url, '/' ) . ( false === strpos( $url, '/services/collector' ) ? '/services/collector/event' : '' ), $lines, array( 'Authorization' => 'Splunk ' . $token ) );
			case 'webhook':
				$url = $sec( 'url' );
				if ( ! DoctorX_Hardening_Activity_Forward::valid_url( $url ) ) {
					return __( 'No valid address is kept (or it does not open on this site).', 'doctorx-hardening' );
				}
				$secret = $sec( 'signing_secret' );
				foreach ( $rows as $r ) {
					$body    = wp_json_encode( array( 'site' => home_url( '/' ), 'event' => self::event( $r ) ), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR );
					$headers = '' !== self::uid( $r ) ? array( 'X-DRX-Event-Id' => self::uid( $r ) ) : array();
					if ( '' !== $secret ) {
						$headers['X-DRX-Signature'] = 'sha256=' . hash_hmac( 'sha256', $body, $secret );
					}
					$res = self::http( $url, $body, $headers );
					if ( true !== $res ) {
						return $res;
					}
				}
				return true;
			case 'db':
				return __( 'Another database is not a destination in this edition of the plugin. Delete this destination.', 'doctorx-hardening' );
		}
		return __( 'Unknown kind of destination.', 'doctorx-hardening' );
	}

	/**
	 * Is this an address a destination can have: http(s), a host, any port? Checked here without a DNS lookup
	 * (WordPress's wp_http_validate_url() asks DNS and allows only ports 80, 443 and 8080; Splunk listens on 8088).
	 *
	 * @param string $url Address.
	 * @return bool
	 */
	public static function valid_url( $url ) {
		$u = wp_parse_url( (string) $url );
		return is_array( $u ) && isset( $u['scheme'], $u['host'] ) && in_array( strtolower( $u['scheme'] ), array( 'https', 'http' ), true ) && (bool) preg_match( '/^[a-z0-9.-]+$|^\[[0-9a-f:]+\]$/i', $u['host'] ) && ! isset( $u['user'] ) && ( ! isset( $u['port'] ) || ( $u['port'] > 0 && $u['port'] < 65536 ) );
	}

	/**
	 * POST JSON (or a prepared body) with short time limits. Requests are marked so the HTTP monitor leaves them out.
	 *
	 * @param string       $url     Address.
	 * @param array|string $body    Body (arrays are sent as JSON).
	 * @param array        $headers More headers.
	 * @return true|string
	 */
	public static function http( $url, $body, array $headers = array() ) {
		$host              = strtolower( trim( (string) wp_parse_url( (string) $url, PHP_URL_HOST ), '[]' ) );
		list( $why, $ips ) = self::vet( $host, 'webhook' );
		if ( '' !== $why ) {
			return $why;
		}
		$proxy = new WP_HTTP_Proxy();
		$proxy = $proxy->is_enabled() && $proxy->send_through_proxy( $url ); // The proxy looks the name up itself.
		if ( ! $ips && ! $proxy ) {
			return self::not_found( $host ); // Not found here: never left for the HTTP library to look up again.
		}
		$pin     = null;
		$sent    = false;
		$pinned  = false;
		$curl_no = false;
		if ( $ips && ! $proxy && ! filter_var( $host, FILTER_VALIDATE_IP ) ) {
			// Connect to the address just checked (the name stays in the Host header and for TLS: SNI, certificate).
			// Only cURL can hold the request to that address. When this server's cURL cannot (missing, no SSL for an
			// https address, too old to be told the address), nothing is sent.
			$scheme = strtolower( (string) wp_parse_url( (string) $url, PHP_URL_SCHEME ) );
			$curl   = self::pin_transport( 'http' !== $scheme );
			$port   = (int) wp_parse_url( (string) $url, PHP_URL_PORT );
			$port   = $port ? $port : ( 'http' === $scheme ? 80 : 443 );
			$ip     = self::pick( $ips );
			$entry  = $host . ':' . $port . ':' . ( false !== strpos( $ip, ':' ) ? '[' . $ip . ']' : $ip );
			// This request goes through cURL, whatever transport WordPress would take for it. Without a cURL that can
			// hold it, it stops here, before anything is sent.
			$force = static function ( &$req_url, &$req_headers, &$data, &$type, &$options ) use ( $curl, &$sent, &$curl_no, &$force ) {
				if ( '' === $curl ) {
					$curl_no = true;
					self::stop_unpinned();
				}
				$sent = true;
				if ( ! self::runs_last( 'requests-requests.before_request', $force ) ) {
					self::stop_unpinned(); // Another plugin hooked after this one could still choose another transport: nothing is sent.
				}
				$options['transport'] = $curl;
			};
			$pin = static function ( $handle, $args, $u ) use ( $host, $entry, &$pinned, &$curl_no, &$pin ) {
				if ( strtolower( (string) wp_parse_url( (string) $u, PHP_URL_HOST ) ) === $host ) {
					if ( ! self::runs_last( 'http_api_curl', $pin ) || has_action( 'requests-curl.before_send' ) ) {
						self::stop_unpinned(); // Another plugin hooked after this one could still change the connection: nothing is sent.
					}
					$pinned = curl_setopt_array( $handle, self::connect_to_none( $u ) + array( CURLOPT_RESOLVE => array( $entry ) ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions
					if ( ! $pinned ) {
						$curl_no = true;
						self::stop_unpinned(); // cURL did not take the address: the request is not sent.
					}
				}
			};
			// Another plugin switched this request to fsockopen after the choice above: it stops before it connects.
			$stop = static function () {
				self::stop_unpinned();
			};
			add_action( 'requests-requests.before_request', $force, PHP_INT_MAX, 5 );
			add_action( 'http_api_curl', $pin, PHP_INT_MAX, 3 );
			add_action( 'requests-fsockopen.before_request', $stop, PHP_INT_MAX );
		}
		try {
			$res = wp_remote_post(
				$url,
				array(
					'timeout'     => 5,
					'redirection' => 0,
					'sslverify'   => true,
					'headers'     => array_merge( array( 'Content-Type' => 'application/json', 'X-DRX-Activity' => '1' ), $headers ),
					'body'        => is_string( $body ) ? $body : wp_json_encode( $body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR ),
				)
			);
		} finally {
			if ( $pin ) {
				remove_action( 'requests-requests.before_request', $force, PHP_INT_MAX );
				remove_action( 'http_api_curl', $pin, PHP_INT_MAX );
				remove_action( 'requests-fsockopen.before_request', $stop, PHP_INT_MAX );
			}
		}
		if ( $curl_no ) {
			return __( 'Not sent: the PHP of this server has no cURL that can send the request only to the address that was checked. Ask your host to turn on the PHP cURL extension with SSL.', 'doctorx-hardening' );
		}
		if ( $pin && $sent && ! $pinned ) {
			// Another plugin hooked after this one could change how it is sent: it was stopped before anything was sent.
			return __( 'Not sent: another plugin on this site changes how requests are sent, so this one could not be held to the address that was checked.', 'doctorx-hardening' );
		}
		if ( is_wp_error( $res ) ) {
			return $res->get_error_message();
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		/* translators: %d: HTTP status */
		return $code >= 200 && $code < 300 ? true : sprintf( __( 'The destination answered %d.', 'doctorx-hardening' ), $code );
	}

	/**
	 * The cURL transport of WordPress when it can hold a request to the checked address: cURL is there, with SSL for
	 * an https address, and knows CURLOPT_RESOLVE (cURL 7.21.3).
	 *
	 * @param bool $https An https address.
	 * @return string The transport class, or '' when this server cannot.
	 */
	private static function pin_transport( $https ) {
		if ( ! function_exists( 'curl_version' ) || ! function_exists( 'curl_setopt_array' ) || ! defined( 'CURLOPT_RESOLVE' ) ) {
			return '';
		}
		$need = array( 'ssl' => (bool) $https );
		if ( class_exists( 'WpOrg\Requests\Transport\Curl' ) ) {
			$class = 'WpOrg\Requests\Transport\Curl';
			$can   = WpOrg\Requests\Transport\Curl::test( $need );
		} elseif ( class_exists( 'Requests_Transport_cURL' ) ) {
			$class = 'Requests_Transport_cURL';
			$can   = Requests_Transport_cURL::test( $need );
		} else {
			return '';
		}
		if ( ! $can ) {
			return '';
		}
		$cv = curl_version();
		return (int) ( $cv['version_number'] ?? 0 ) >= 0x071503 ? $class : '';
	}

	/**
	 * Does this callback run last on the hook, so that nothing hooked there after it can still change the request?
	 * (WordPress keeps the priorities of a hook in order, and the callbacks of one priority in the order they came.)
	 *
	 * @param string   $hook The hook.
	 * @param callable $fn   The callback.
	 * @return bool
	 */
	private static function runs_last( $hook, $fn ) {
		global $wp_filter;
		if ( ! isset( $wp_filter[ $hook ] ) || ! ( $wp_filter[ $hook ] instanceof WP_Hook ) ) {
			return false;
		}
		$all  = $wp_filter[ $hook ]->callbacks;
		$last = end( $all );
		$one  = is_array( $last ) ? end( $last ) : false;
		return is_array( $one ) && isset( $one['function'] ) && $one['function'] === $fn;
	}

	/**
	 * What the pin also sets: an empty CURLOPT_CONNECT_TO (a plugin could have set it to send the request to another
	 * address) and, unless WordPress sends this address through the proxy of the website (WP_PROXY_HOST), no proxy.
	 * cURL takes a proxy from the environment of PHP (http_proxy, https_proxy, all_proxy) by itself, and a proxy
	 * looks the name up again (review 1 of wmpc2).
	 *
	 * @param string $url The address asked.
	 * @return array cURL options.
	 */
	private static function connect_to_none( $url ) {
		$none  = array();
		$proxy = new WP_HTTP_Proxy();
		if ( ! ( $proxy->is_enabled() && $proxy->send_through_proxy( (string) $url ) ) ) {
			$none[ CURLOPT_PROXY ] = '';
		}
		if ( defined( 'CURLOPT_CONNECT_TO' ) ) {
			$none[ CURLOPT_CONNECT_TO ] = array();
		}
		return $none;
	}

	/**
	 * Stop the request in a transport step (WordPress gives back its words as a WP_Error).
	 *
	 * @throws Exception Always.
	 */
	private static function stop_unpinned() {
		if ( class_exists( 'WpOrg\Requests\Exception' ) ) {
			throw new WpOrg\Requests\Exception( 'drx_hardening_unpinned', 'drx_hardening_unpinned' );
		}
		throw new Requests_Exception( 'drx_hardening_unpinned', 'drx_hardening_unpinned' );
	}

	/** RFC 5424 lines to a syslog server: UDP (one datagram each), TCP or TLS (octet counting, RFC 6587). */
	private static function send_syslog( array $d, array $rows, $token ) {
		$host  = isset( $d['host'] ) ? trim( (string) $d['host'] ) : '';
		$port  = isset( $d['port'] ) ? (int) $d['port'] : 514;
		$proto = isset( $d['proto'] ) && in_array( $d['proto'], array( 'udp', 'tcp', 'tls' ), true ) ? $d['proto'] : 'udp';
		if ( '' === $host || ! preg_match( '/^[a-z0-9.:\[\]-]+$/i', $host ) || $port < 1 || $port > 65535 ) {
			return __( 'The server or its port is missing.', 'doctorx-hardening' );
		}
		list( $why, $ips ) = self::vet( $host, 'rsyslog' );
		if ( '' !== $why ) {
			return $why;
		}
		if ( ! $ips ) {
			return self::not_found( $host );
		}
		// Connect to the address just checked; with TLS the certificate is still checked against the name entered.
		$name = strtolower( trim( $host, '[]' ) );
		$ip   = self::pick( $ips );
		$ssl  = array( 'verify_peer' => true, 'verify_peer_name' => true, 'SNI_enabled' => true, 'peer_name' => $name );
		$ca   = self::ca_file();
		if ( '' !== $ca && is_readable( $ca ) ) {
			$ssl['cafile'] = $ca;
		}
		$ctx  = stream_context_create( array( 'ssl' => $ssl ) );
		$errn = 0;
		$errs = '';
		$sock = @stream_socket_client( $proto . '://' . ( false !== strpos( $ip, ':' ) ? '[' . $ip . ']' : $ip ) . ':' . $port, $errn, $errs, 3, STREAM_CLIENT_CONNECT, $ctx ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		if ( ! $sock ) {
			/* translators: %s: the error */
			return sprintf( __( 'No connection: %s', 'doctorx-hardening' ), '' !== $errs ? $errs : (string) $errn );
		}
		stream_set_timeout( $sock, 3 );
		foreach ( $rows as $r ) {
			$line = self::rfc5424( $r, isset( $d['app'] ) ? (string) $d['app'] : 'wordpress', $token, self::facility_number( isset( $d['facility'] ) ? $d['facility'] : 'user' ) );
			$data = 'udp' === $proto ? $line : strlen( $line ) . ' ' . $line;
			if ( false === @fwrite( $sock, $data ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions
				fclose( $sock ); // phpcs:ignore WordPress.WP.AlternativeFunctions
				return __( 'The server closed the connection.', 'doctorx-hardening' );
			}
		}
		fclose( $sock ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		return true;
	}

	/**
	 * The event as it is forwarded: what happened, who, from where, and every detail (addresses included, as
	 * Simple History forwards them).
	 *
	 * @param object $r Row.
	 * @return array
	 */
	public static function event( $r ) {
		$u = $r->user_id ? get_userdata( (int) $r->user_id ) : false;
		return array(
			'id'          => (int) $r->id,
			'uid'         => self::uid( $r ),
			'date'        => gmdate( 'c', (int) strtotime( $r->created_at . ' UTC' ) ),
			'last_date'   => gmdate( 'c', (int) strtotime( $r->last_at . ' UTC' ) ),
			'logger'      => (string) $r->logger,
			'level'       => (string) $r->level,
			'message_key' => (string) $r->message_key,
			'message'     => DoctorX_Hardening_Activity::text( $r ),
			'initiator'   => (string) $r->initiator,
			'user'        => array(
				'id'    => (int) $r->user_id,
				'login' => (string) $r->user_login,
				'email' => $u ? (string) $u->user_email : '',
			),
			'ip'          => (string) $r->ip,
			'xff'         => (string) $r->xff,
			'user_agent'  => (string) $r->ua,
			'via'         => (string) $r->via,
			'count'       => (int) $r->count,
			'object'      => array( 'type' => (string) $r->object_type, 'id' => (int) $r->object_id, 'name' => (string) $r->object_name ),
			'context'     => DoctorX_Hardening_Activity::context( $r ),
		);
	}

	/**
	 * The delivery id of an event: this website, the event's number and its count ("onlineid.ca/4521/3"). Delivery is
	 * at least once (a destination that failed half-way, or a request and the backlog job at the same moment, can send
	 * an event twice): the same uid is the same event in the same state, so a receiver can drop repeats. A failed
	 * sign-in counted again on an earlier event is sent again with a higher count, hence a new uid; the newest count
	 * wins. Webhooks also get it in the X-DRX-Event-Id header; the database destination keeps one row per event.
	 *
	 * @param object $r Row.
	 * @return string
	 */
	public static function uid( $r ) {
		if ( (int) $r->id <= 0 ) {
			return ''; // Not a kept event (a test, or a line of the log file written before the row had its number).
		}
		$home = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		$path = trim( (string) wp_parse_url( home_url(), PHP_URL_PATH ), '/' );
		return $home . ( '' !== $path ? '/' . $path : '' ) . '/' . (int) $r->id . '/' . max( 1, (int) $r->count );
	}

	/**
	 * One event as one line of text in a format.
	 *
	 * @param object $r      Row.
	 * @param string $format jsonl, logfmt or rfc5424.
	 * @return string Without the line end.
	 */
	public static function format( $r, $format ) {
		if ( 'jsonl' === $format ) {
			return (string) wp_json_encode( self::event( $r ), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR );
		}
		if ( 'rfc5424' === $format ) {
			return self::rfc5424( $r, 'wordpress', '', 1 );
		}
		$pairs = array(
			'time'        => gmdate( 'c', (int) strtotime( $r->last_at . ' UTC' ) ),
			'level'       => $r->level,
			'logger'      => $r->logger,
			'key'         => $r->message_key,
			'msg'         => DoctorX_Hardening_Activity::text( $r ),
			'initiator'   => $r->initiator,
			'user_id'     => (int) $r->user_id,
			'user'        => $r->user_login,
			'ip'          => $r->ip,
			'xff'         => $r->xff,
			'via'         => $r->via,
			'count'       => (int) $r->count,
			'event_id'    => (int) $r->id,
		);
		if ( '' !== self::uid( $r ) ) {
			$pairs['uid'] = self::uid( $r );
		}
		$out = array();
		foreach ( $pairs as $k => $v ) {
			$v = DoctorX_Hardening_Activity::clean( (string) $v );
			$v = str_replace( array( "\r", "\n" ), ' ', $v );
			$out[] = $k . '=' . ( '' === $v || preg_match( '/[\s"=\\\\]/', $v ) ? '"' . addcslashes( $v, '"\\' ) . '"' : $v );
		}
		return implode( ' ', $out );
	}

	/**
	 * An RFC 5424 syslog line: <PRI>1 TIMESTAMP HOST APP PROCID MSGID [SD] MSG (MSG in UTF-8 with a BOM).
	 *
	 * @param object $r        Row.
	 * @param string $app      APP-NAME.
	 * @param string $token    Optional token, sent as [token@32473 value="..."] (for services that ask for one).
	 * @param int    $facility Facility number.
	 * @return string
	 */
	public static function rfc5424( $r, $app = 'wordpress', $token = '', $facility = 1 ) {
		$esc  = static function ( $v ) {
			return str_replace( array( '\\', '"', ']' ), array( '\\\\', '\\"', '\\]' ), DoctorX_Hardening_Activity::clean( (string) $v ) );
		};
		$name = static function ( $v, $max ) {
			$v = preg_replace( '/[^\x21-\x7E]/', '', (string) $v );
			return '' === $v ? '-' : substr( $v, 0, $max );
		};
		$pri  = (int) $facility * 8 + self::severity( $r->level );
		$host = $name( (string) wp_parse_url( home_url(), PHP_URL_HOST ), 255 );
		$sd   = '[' . self::SD_ID . ' logger="' . $esc( $r->logger ) . '" key="' . $esc( $r->message_key ) . '" initiator="' . $esc( $r->initiator ) . '" user_id="' . (int) $r->user_id . '" user="' . $esc( $r->user_login ) . '" ip="' . $esc( $r->ip ) . '" via="' . $esc( $r->via ) . '" count="' . (int) $r->count . '" event_id="' . (int) $r->id . '"' . ( '' !== self::uid( $r ) ? ' uid="' . $esc( self::uid( $r ) ) . '"' : '' ) . ']';
		if ( '' !== (string) $token ) {
			$sd = '[token@32473 value="' . $esc( $token ) . '"]' . $sd;
		}
		$msg = str_replace( array( "\r", "\n" ), ' ', DoctorX_Hardening_Activity::clean( DoctorX_Hardening_Activity::text( $r ) ) );
		return '<' . $pri . '>1 ' . gmdate( 'Y-m-d\TH:i:s\Z', (int) strtotime( $r->last_at . ' UTC' ) ) . ' ' . $host . ' ' . $name( $app, 48 ) . ' ' . (int) getmypid() . ' ' . $name( $r->message_key, 32 ) . ' ' . $sd . " \xEF\xBB\xBF" . $msg;
	}

	/** @return int Syslog severity of a level. */
	public static function severity( $level ) {
		$map = array( 'emergency' => 0, 'alert' => 1, 'critical' => 2, 'error' => 3, 'warning' => 4, 'notice' => 5, 'info' => 6, 'debug' => 7 );
		return isset( $map[ $level ] ) ? $map[ $level ] : 6;
	}

	/** @return int PHP's LOG_* facility constant. */
	private static function facility( $name ) {
		$map = array( 'user' => LOG_USER, 'auth' => LOG_AUTH, 'daemon' => LOG_DAEMON );
		if ( defined( 'LOG_LOCAL0' ) ) {
			foreach ( range( 0, 7 ) as $i ) {
				$map[ 'local' . $i ] = constant( 'LOG_LOCAL' . $i );
			}
		}
		return isset( $map[ $name ] ) ? $map[ $name ] : LOG_USER;
	}

	/** @return int RFC 5424 facility number. */
	public static function facility_number( $name ) {
		$map = array( 'user' => 1, 'auth' => 4, 'daemon' => 3 );
		foreach ( range( 0, 7 ) as $i ) {
			$map[ 'local' . $i ] = 16 + $i;
		}
		return isset( $map[ $name ] ) ? $map[ $name ] : 1;
	}

	/** @return array id => status (ok_at, fail_at, error, sent). */
	public static function status() {
		$s = get_option( self::STATUS, array() );
		return is_array( $s ) ? $s : array();
	}

	/**
	 * Send a test event to one destination now, whatever the switches (the settings screen's "Send a test").
	 *
	 * @param string $id Destination.
	 * @return true|string
	 */
	public static function test( $id ) {
		$s = DoctorX_Hardening_Activity::settings();
		if ( ! isset( $s['forward_dest'][ $id ] ) || ! is_array( $s['forward_dest'][ $id ] ) ) {
			return __( 'There is no such destination.', 'doctorx-hardening' );
		}
		if ( ! self::may_send() && 'syslog' !== ( isset( $s['forward_dest'][ $id ]['type'] ) ? $s['forward_dest'][ $id ]['type'] : '' ) ) {
			return self::off_text();
		}
		$me  = wp_get_current_user();
		$row = (object) array(
			'id'          => 0,
			'created_at'  => gmdate( 'Y-m-d H:i:s' ),
			'last_at'     => gmdate( 'Y-m-d H:i:s' ),
			'logger'      => DoctorX_Hardening_Activity::OWN,
			'level'       => 'info',
			'message_key' => 'forward_test',
			'message'     => 'This is a test from the activity record of {site}.',
			'initiator'   => 'wp_user',
			'user_id'     => (int) $me->ID,
			'user_login'  => (string) $me->user_login,
			'object_type' => '',
			'object_id'   => 0,
			'object_name' => '',
			'ip'          => '',
			'xff'         => '',
			'ua'          => '',
			'via'         => 'web',
			'count'       => 1,
			'names'       => '',
			'context'     => wp_json_encode( array( 'site' => home_url( '/' ) ) ),
			'sticky'      => 0,
		);
		$res = self::send( (string) $id, $s['forward_dest'][ $id ], array( $row ) );
		$all = self::status();
		$st  = isset( $all[ $id ] ) ? $all[ $id ] : array();
		if ( true === $res ) {
			$st['ok_at'] = time();
		} else {
			$st['fail_at'] = time();
			$st['error']   = mb_substr( (string) $res, 0, 300 );
		}
		$all[ $id ] = $st;
		update_option( self::STATUS, $all, false );
		return $res;
	}
}
