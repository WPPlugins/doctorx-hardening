<?php
/**
 * WP-CLI: the firewall (0.20.0).
 *
 *   wp doctorx-hardening firewall status                      where it stands and where it runs
 *   wp doctorx-hardening firewall mode <off|learning|protect> switch it
 *   wp doctorx-hardening firewall install-early               run it before WordPress (auto_prepend_file)
 *   wp doctorx-hardening firewall remove-early                stop running it before WordPress
 *   wp doctorx-hardening firewall block <value> [--kind=ip] [--reason=<text>] [--hours=<n>]
 *   wp doctorx-hardening firewall unblock <address|block id>  lift a block
 *   wp doctorx-hardening firewall blocks                      list the blocks made by hand
 *   wp doctorx-hardening firewall log [--n=50] [--reason=<reason>]
 *   wp doctorx-hardening firewall test <url> [--method=GET] [--ip=<address>] [--ua=<text>] [--referer=<url>] [--data=<a=1&b=2>]
 *   wp doctorx-hardening firewall import-wordfence [--dry-run]  this part of the Wordfence import
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

if ( defined( 'WP_CLI' ) && WP_CLI && class_exists( 'WP_CLI_Command' ) ) {

	/**
	 * The firewall from the command line.
	 */
	class DoctorX_Hardening_Firewall_CLI extends WP_CLI_Command {

		/**
		 * Where the firewall stands and where it runs.
		 *
		 * ## EXAMPLES
		 *
		 *     wp doctorx-hardening firewall status
		 */
		public function status( $args, $assoc ) {
			$s     = DoctorX_Hardening_Firewall::settings();
			$st    = DoctorX_Hardening_Firewall::state();
			$early = isset( $st['early'] ) && is_array( $st['early'] ) ? $st['early'] : array();
			$dir   = DoctorX_Hardening_Firewall::data_dir();
			$where = 'inside WordPress (must-use loader)';
			if ( ! empty( $s['early'] ) && ! empty( $early['kind'] ) ) {
				$where = 'manual' === $early['kind'] ? 'before WordPress, once the server lines are added by hand' : 'before WordPress, named in ' . $early['file'];
			}
			$lines = array(
				'Mode:            ' . $s['mode'],
				'Runs:            ' . ( 'off' === $s['mode'] ? 'nowhere (off)' : $where ),
				'Data folder:     ' . ( '' !== $dir ? $dir : 'not made yet' ),
				'DROP list:       ' . ( class_exists( 'DoctorX_Hardening_Drop_List' ) && DoctorX_Hardening_Drop_List::on() ? 'used' : 'not used' ),
				'Countries from:  ' . DoctorX_Hardening_Firewall::country_source(),
				'Blocks by hand:  ' . count( DoctorX_Hardening_Firewall::blocks() ),
				'Log lines:       ' . count( DoctorX_Hardening_Firewall_Log::all() ),
			);
			foreach ( DoctorX_Hardening_Firewall::LIMITS as $k ) {
				$l       = $s['limits'][ $k ];
				$lines[] = sprintf( 'Limit %-10s %s', $k . ':', 'off' === $l[1] ? 'off' : $l[0] . ' a minute, then ' . $l[1] );
			}
			foreach ( DoctorX_Hardening_Firewall::missing() as $m ) {
				$lines[] = 'Missing:         ' . $m;
			}
			foreach ( $lines as $line ) {
				WP_CLI::log( $line );
			}
		}

		/**
		 * Switch the firewall off, to learning (refuses nothing, logs what it would refuse), or to protect.
		 *
		 * ## OPTIONS
		 *
		 * <mode>
		 * : off, learning or protect.
		 */
		public function mode( $args, $assoc ) {
			$mode = isset( $args[0] ) ? (string) $args[0] : '';
			if ( ! in_array( $mode, array( 'off', 'learning', 'protect' ), true ) ) {
				WP_CLI::error( 'Write off, learning or protect.' );
			}
			DoctorX_Hardening_Firewall::save( array( 'mode' => $mode ) );
			if ( 'off' !== $mode ) {
				DoctorX_Hardening_Firewall::install();
				DoctorX_Hardening_Firewall::ensure();
			} else {
				DoctorX_Hardening_Firewall::write_config();
			}
			WP_CLI::success( 'The firewall is ' . $mode . '.' );
		}

		/**
		 * Run the firewall before WordPress (auto_prepend_file in .user.ini or .htaccess; a copy of the file is kept).
		 *
		 * @subcommand install-early
		 */
		public function install_early( $args, $assoc ) {
			if ( ! DoctorX_Hardening_Firewall::on() ) {
				WP_CLI::error( 'Switch the firewall on first: wp doctorx-hardening firewall mode learning' );
			}
			if ( '' === DoctorX_Hardening_Firewall::server_api() ) {
				// The command line cannot see how the web server runs PHP, and a guess could name a file PHP never reads.
				WP_CLI::error( 'It is not known yet how PHP runs on this site. Open Settings, Hardening, Firewall in wp-admin once (or press "Run before WordPress" there), then run this again.' );
			}
			$r = DoctorX_Hardening_Firewall::install_early();
			if ( '' !== $r['manual'] ) {
				WP_CLI::log( $r['manual'] );
			}
			if ( $r['ok'] ) {
				WP_CLI::success( $r['msg'] );
			} else {
				WP_CLI::warning( $r['msg'] );
			}
		}

		/**
		 * Stop running the firewall before WordPress (a copy of the file is kept; a line that was there before ours applies again).
		 *
		 * @subcommand remove-early
		 */
		public function remove_early( $args, $assoc ) {
			$r = DoctorX_Hardening_Firewall::remove_early();
			if ( $r['ok'] ) {
				WP_CLI::success( $r['msg'] );
			} else {
				WP_CLI::warning( $r['msg'] );
			}
		}

		/**
		 * Block an address or range (or a country, browser name, referring page or host name).
		 *
		 * ## OPTIONS
		 *
		 * <value>
		 * : 203.0.113.7, 203.0.113.0/24, 203.0.113.1-203.0.113.9, or with --kind a country code or a pattern.
		 *
		 * [--kind=<kind>]
		 * : ip, country, ua, ref or host.
		 * ---
		 * default: ip
		 * ---
		 *
		 * [--reason=<text>]
		 * : Why.
		 *
		 * [--hours=<n>]
		 * : For how long (0 or none: until removed).
		 */
		public function block( $args, $assoc ) {
			$hours = isset( $assoc['hours'] ) ? (float) $assoc['hours'] : 0;
			$r     = DoctorX_Hardening_Firewall::block( isset( $assoc['kind'] ) ? (string) $assoc['kind'] : 'ip', isset( $args[0] ) ? (string) $args[0] : '', $hours > 0 ? (int) round( $hours * HOUR_IN_SECONDS ) : 0, isset( $assoc['reason'] ) ? (string) $assoc['reason'] : '' );
			if ( is_wp_error( $r ) ) {
				WP_CLI::error( $r->get_error_message() );
			}
			DoctorX_Hardening_Firewall::write_if_dirty();
			WP_CLI::success( 'Blocked ' . $args[0] . ( $hours > 0 ? ' for ' . $hours . ' hours.' : ' until removed.' ) );
		}

		/**
		 * Lift the blocks of an address (by hand, automatic, probe ban), or remove a block by its id.
		 *
		 * ## OPTIONS
		 *
		 * <address-or-id>
		 * : An address, or the id "blocks" shows.
		 */
		public function unblock( $args, $assoc ) {
			$v = isset( $args[0] ) ? (string) $args[0] : '';
			if ( preg_match( '/^[a-f0-9]{16}$/', $v ) && isset( DoctorX_Hardening_Firewall::blocks()[ $v ] ) ) {
				DoctorX_Hardening_Firewall::unblock_id( $v );
				DoctorX_Hardening_Firewall::write_if_dirty();
				WP_CLI::success( 'Block ' . $v . ' removed.' );
				return;
			}
			if ( '' === DoctorX_Hardening_Firewall_Engine::plain( $v ) ) {
				WP_CLI::error( 'Name an address, or a block id from: wp doctorx-hardening firewall blocks' );
			}
			$r = DoctorX_Hardening_Firewall::unblock_address( $v );
			DoctorX_Hardening_Firewall::write_if_dirty();
			if ( $r['ranges'] ) {
				WP_CLI::warning( $v . ' is still inside a blocked range: ' . implode( ', ', $r['ranges'] ) . '. Remove that block by its id, or put the address on the trusted list.' );
			}
			WP_CLI::success( $r['lifted'] . ' block(s) lifted for ' . $v . '.' );
		}

		/**
		 * List the blocks made by hand.
		 *
		 * [--format=<format>]
		 * : table, json or csv.
		 * ---
		 * default: table
		 * ---
		 */
		public function blocks( $args, $assoc ) {
			$rows = array();
			foreach ( DoctorX_Hardening_Firewall::blocks() as $id => $b ) {
				$rows[] = array(
					'id'     => $id,
					'kind'   => $b['kind'],
					'value'  => $b['value'],
					'until'  => 0 === (int) $b['until'] ? 'forever' : wp_date( 'Y-m-d H:i', (int) $b['until'] ),
					'reason' => $b['why'],
				);
			}
			WP_CLI\Utils\format_items( isset( $assoc['format'] ) ? $assoc['format'] : 'table', $rows, array( 'id', 'kind', 'value', 'until', 'reason' ) );
		}

		/**
		 * The newest refused (and would-have-refused) requests.
		 *
		 * ## OPTIONS
		 *
		 * [--n=<n>]
		 * : How many.
		 * ---
		 * default: 50
		 * ---
		 *
		 * [--reason=<reason>]
		 * : Only this reason (rule, banned-url, ip, country, rate-all, would, ...).
		 *
		 * [--format=<format>]
		 * : table, json or csv.
		 * ---
		 * default: table
		 * ---
		 */
		public function log( $args, $assoc ) {
			$rows = array();
			foreach ( DoctorX_Hardening_Firewall_Log::newest( max( 1, (int) ( isset( $assoc['n'] ) ? $assoc['n'] : 50 ) ), isset( $assoc['reason'] ) ? sanitize_key( $assoc['reason'] ) : '' ) as $r ) {
				$rows[] = array(
					'time'    => wp_date( 'Y-m-d H:i:s', (int) $r['t'] ),
					'address' => $r['ip'],
					'country' => $r['cc'],
					'request' => $r['m'] . ' ' . $r['p'],
					'done'    => $r['a'],
					'reason'  => $r['why'] . ( '' !== $r['r'] ? ' ' . $r['r'] : '' ),
					'ref'     => $r['id'],
					'browser' => mb_substr( (string) $r['ua'], 0, 60 ),
				);
			}
			WP_CLI\Utils\format_items( isset( $assoc['format'] ) ? $assoc['format'] : 'table', $rows, array( 'time', 'address', 'country', 'request', 'done', 'reason', 'ref', 'browser' ) );
		}

		/**
		 * Show what the firewall would do with a request, and which rule it meets. Nothing is counted or written.
		 *
		 * ## OPTIONS
		 *
		 * <url>
		 * : The address asked for, such as "/?s=1 union select 1,2" or https://example.com/wp-config.php.bak
		 *
		 * [--method=<method>]
		 * : GET or POST.
		 * ---
		 * default: GET
		 * ---
		 *
		 * [--ip=<address>]
		 * : The visitor's address.
		 * ---
		 * default: 203.0.113.10
		 * ---
		 *
		 * [--ua=<text>]
		 * : The browser name.
		 * ---
		 * default: Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0
		 * ---
		 *
		 * [--referer=<url>]
		 * : The page it came from.
		 *
		 * [--data=<fields>]
		 * : Form fields sent, written a=1&b=2.
		 */
		public function test( $args, $assoc ) {
			$url   = isset( $args[0] ) ? (string) $args[0] : '/';
			$parts = wp_parse_url( $url );
			$path  = isset( $parts['path'] ) ? (string) $parts['path'] : '/';
			$query = isset( $parts['query'] ) ? (string) $parts['query'] : '';
			$get   = array();
			$post  = array();
			parse_str( $query, $get );
			if ( isset( $assoc['data'] ) ) {
				parse_str( (string) $assoc['data'], $post );
			}
			$method = strtoupper( isset( $assoc['method'] ) ? (string) $assoc['method'] : 'GET' );
			$server = array(
				'REQUEST_METHOD'  => $method,
				'REQUEST_URI'     => $path . ( '' !== $query ? '?' . $query : '' ),
				'REMOTE_ADDR'     => isset( $assoc['ip'] ) ? (string) $assoc['ip'] : '203.0.113.10',
				'HTTP_HOST'       => isset( $parts['host'] ) ? (string) $parts['host'] : (string) wp_parse_url( home_url(), PHP_URL_HOST ),
				'HTTP_USER_AGENT' => isset( $assoc['ua'] ) ? (string) $assoc['ua'] : 'Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0',
			);
			if ( isset( $assoc['referer'] ) ) {
				$server['HTTP_REFERER'] = (string) $assoc['referer'];
			}
			if ( 'POST' === $method ) {
				$server['CONTENT_TYPE'] = 'application/x-www-form-urlencoded';
			}
			$c = DoctorX_Hardening_Firewall::build( true );
			if ( 'off' === $c['mode'] ) {
				$c['mode'] = 'protect';
				WP_CLI::log( 'The firewall is off: this shows what it would do when protecting.' );
			}
			$c['data'] = DoctorX_Hardening_Firewall::data_dir();
			$req       = DoctorX_Hardening_Firewall_Engine::make(
				array(
					'server' => $server,
					'get'    => $get,
					'post'   => $post,
				)
			);
			$d         = DoctorX_Hardening_Firewall_Engine::decide( $req, $c, false );
			if ( 'pass' === $d['act'] ) {
				WP_CLI::success( 'Let through: no rule, block or limit met.' );
				return;
			}
			$done = array(
				'block'    => 'Refused (403)',
				'throttle' => 'Slowed down (503)',
				'would'    => 'Let through, but written in the log as "would have refused"',
			);
			WP_CLI::log( 'Done:    ' . ( isset( $done[ $d['act'] ] ) ? $done[ $d['act'] ] : $d['act'] ) );
			WP_CLI::log( 'Reason:  ' . DoctorX_Hardening_Firewall_Log::reason_label( $d['why'] ) . ' (' . $d['why'] . ')' );
			if ( '' !== $d['rule'] ) {
				WP_CLI::log( 'Rule:    ' . $d['rule'] );
			}
			WP_CLI::log( 'What:    ' . $d['what'] );
			if ( '' !== $d['in'] ) {
				WP_CLI::log( 'Found in: ' . $d['in'] );
			}
			if ( '' !== $d['never'] && 'learning' !== $d['never'] ) {
				WP_CLI::log( 'Never blocked: ' . $d['never'] );
			}
			if ( $d['auto'] > 0 ) {
				WP_CLI::log( 'The address would be blocked for ' . round( $d['auto'] / HOUR_IN_SECONDS, 2 ) . ' hours.' );
			}
		}

		/**
		 * Bring Wordfence's firewall settings and blocks over (this part of the Wordfence import).
		 *
		 * ## OPTIONS
		 *
		 * [--dry-run]
		 * : List what would be brought over, change nothing.
		 *
		 * @subcommand import-wordfence
		 */
		public function import_wordfence( $args, $assoc ) {
			$dry = ! empty( $assoc['dry-run'] );
			foreach ( DoctorX_Hardening_Firewall_Import::import_wordfence( $dry ) as $line ) {
				WP_CLI::log( $line );
			}
			DoctorX_Hardening_Firewall::write_if_dirty();
		}
	}

	WP_CLI::add_command( 'doctorx-hardening firewall', 'DoctorX_Hardening_Firewall_CLI' );
}
