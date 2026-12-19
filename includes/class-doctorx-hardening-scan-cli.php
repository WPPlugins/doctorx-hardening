<?php
/**
 * WP-CLI: the security scan.
 *
 *   wp doctorx-hardening scan run                   run a scan here, step after step, and say what it found
 *   wp doctorx-hardening scan status                the scan under way, or the last one
 *   wp doctorx-hardening scan issues [--all]        the issues of the last scan (--all: ignored ones too)
 *   wp doctorx-hardening scan ignore <id> [--always]  ignore an issue until it changes (or always)
 *   wp doctorx-hardening scan unignore <id>         show an ignored issue again
 *   wp doctorx-hardening scan import-wordfence [--yes]  take over Wordfence's scan settings (without --yes: only say what)
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

if ( defined( 'WP_CLI' ) && WP_CLI && class_exists( 'WP_CLI_Command' ) ) {

	/**
	 * The security scan of Settings → Hardening → Scan.
	 */
	class DoctorX_Hardening_Scan_CLI extends WP_CLI_Command {

		/** The scan runs on the main site of a network only. */
		private function here() {
			if ( ! DoctorX_Hardening_Scan::here() ) {
				WP_CLI::error( 'On a network the scan runs on the main site only. Run it there (leave out --url, or use the main site\'s address).' );
			}
		}

		/**
		 * Run a scan now, here, step after step (a scan under way is carried on).
		 *
		 * ## OPTIONS
		 *
		 * [--quiet-steps]
		 * : Say nothing between steps.
		 */
		public function run( $args, $assoc ) {
			$this->here();
			if ( ! DoctorX_Hardening_Scan::state() && 'busy' === DoctorX_Hardening_Scan::start( 'cli' ) ) {
				WP_CLI::error( 'The scan that was stopped is still ending its last step. Try again in a minute.' );
			}
			$labels = DoctorX_Hardening_Scan_Checks::labels();
			$tell   = empty( $assoc['quiet-steps'] )
				? static function ( $st ) use ( $labels ) {
					if ( ! is_array( $st ) ) {
						return;
					}
					$check = isset( $st['todo'][ $st['i'] ] ) ? $st['todo'][ $st['i'] ] : '';
					WP_CLI::log( sprintf( 'Step %d: check %d of %d (%s), %d files read.', (int) $st['steps'], min( (int) $st['i'] + 1, count( $st['todo'] ) ), count( $st['todo'] ), isset( $labels[ $check ] ) ? $labels[ $check ] : $check, (int) $st['files'] ) );
				}
				: null;
			$now = DoctorX_Hardening_Scan::state();
			$run = $now && isset( $now['run'] ) ? (string) $now['run'] : '';
			$r   = DoctorX_Hardening_Scan::run_all( $tell );
			if ( 'wait' === $r ) {
				WP_CLI::error(
					DoctorX_Hardening_Scan::memory_short()
						? 'The scan could not move on here: the site did not have enough free memory for it. It goes on by itself in five minutes.'
						: 'The scan could not move on here: one check took the whole step. It goes on by itself in five minutes.'
				);
			}
			if ( 'more' === $r ) {
				WP_CLI::error( 'The scan is not finished after the 5000 steps one run may take. It goes on by itself in the background: "wp doctorx-hardening scan status" shows how far it is.' );
			}
			$failed = DoctorX_Hardening_Scan::failed();
			if ( 'idle' === $r && $failed && '' !== $run && $run === $failed['run'] ) {
				$says = array(
					'none'   => 'No scan finished before it, so there are no results yet.',
					'start'  => 'The results kept are those of an earlier start of its own, saved before it started again (what it reads was changed in Settings while it ran).',
					'before' => 'The results of the scan before are kept.',
				);
				WP_CLI::error( 'The scan could not save its results: three steps in a row ended while it wrote them (PHP stopped them, on an error or at a time or memory limit of the server, or they ran over two minutes). ' . $says[ DoctorX_Hardening_Scan::kept( $failed, DoctorX_Hardening_Scan::issues() ) ] );
			}
			if ( 'done' !== $r ) {
				WP_CLI::error( 'busy' === $r ? 'Another step of the scan kept running. Try again in two minutes.' : 'The scan did not finish: it was stopped, or another scan took its place.' );
			}
			$this->status( array(), array() );
		}

		/**
		 * The scan under way, or the last one.
		 */
		public function status( $args, $assoc ) {
			$this->here();
			$st  = DoctorX_Hardening_Scan::state();
			$row = DoctorX_Hardening_Scan::issues();
			if ( $st ) {
				WP_CLI::log( sprintf( 'A scan is under way: check %d of %d, %d files read, started %s ago.', min( (int) $st['i'] + 1, count( $st['todo'] ) ), count( $st['todo'] ), (int) $st['files'], human_time_diff( (int) $st['started'] ) ) );
				if ( ! empty( $st['over'] ) ) {
					WP_CLI::log( sprintf( 'It started over %s ago, when what it reads was changed in Settings: the files are counted from then.', human_time_diff( (int) $st['over'] ) ) );
				}
			}
			$failed = DoctorX_Hardening_Scan::failed();
			if ( $failed ) {
				$says = array(
					'none'   => '',
					'start'  => ' The results below are those of an earlier start of its own, saved before it started again (what it reads was changed in Settings while it ran).',
					'before' => ' The results below are from the scan before.',
				);
				WP_CLI::warning( sprintf( 'The scan of %s could not save its results: three steps in a row ended while it wrote them.', wp_date( 'Y-m-d H:i', (int) $failed['at'] ) ) . $says[ DoctorX_Hardening_Scan::kept( $failed, $row ) ] );
			}
			if ( empty( $row['at'] ) ) {
				WP_CLI::log( 'No scan has finished yet.' );
				return;
			}
			$split  = DoctorX_Hardening_Scan::split();
			$counts = array_fill_keys( array_keys( DoctorX_Hardening_Scan::LEVELS ), 0 );
			foreach ( $split['open'] as $i ) {
				++$counts[ $i['level'] ];
			}
			WP_CLI::log( sprintf( 'Last scan: %s, %d files read, %d skipped as too big.', wp_date( 'Y-m-d H:i', (int) $row['at'] ), (int) $row['files'], (int) $row['skipped'] ) );
			if ( ! empty( $row['again'] ) ) {
				WP_CLI::log( sprintf( 'It started over %d time(s) while it ran, when what it reads was changed in Settings: the files read are those from its last start.', (int) $row['again'] ) );
			}
			WP_CLI::log( sprintf( 'Open issues: %d critical, %d high, %d medium, %d low. Ignored: %d.', $counts['critical'], $counts['high'], $counts['medium'], $counts['low'], count( $split['ignored'] ) ) );
			$labels = DoctorX_Hardening_Scan_Checks::labels();
			foreach ( (array) $row['notes'] as $check => $n ) {
				WP_CLI::log( sprintf( '  %s: %s. %s', isset( $labels[ $check ] ) ? $labels[ $check ] : $check, 'not' === $n['state'] ? 'not checked' : 'checked', $n['text'] ) );
			}
			$next = wp_next_scheduled( DoctorX_Hardening_Scan::HOOK );
			WP_CLI::log( $next ? 'Next daily scan: ' . wp_date( 'Y-m-d H:i', $next ) . '.' : 'The daily scan is off.' );
		}

		/**
		 * The issues of the last scan.
		 *
		 * ## OPTIONS
		 *
		 * [--all]
		 * : Ignored issues too.
		 *
		 * [--format=<format>]
		 * : table, csv, json or yaml.
		 * ---
		 * default: table
		 * ---
		 */
		public function issues( $args, $assoc ) {
			$this->here();
			$split = DoctorX_Hardening_Scan::split();
			$rows  = array();
			foreach ( array( 'open', 'ignored' ) as $part ) {
				if ( 'ignored' === $part && empty( $assoc['all'] ) ) {
					continue;
				}
				foreach ( $split[ $part ] as $id => $i ) {
					$rows[] = array(
						'id'      => $id,
						'level'   => $i['level'],
						'check'   => $i['check'],
						'where'   => $i['where'],
						'what'    => $i['what'],
						'ignored' => 'ignored' === $part ? 'yes' : 'no',
					);
				}
			}
			WP_CLI\Utils\format_items( isset( $assoc['format'] ) ? $assoc['format'] : 'table', $rows, array( 'id', 'level', 'check', 'where', 'what', 'ignored' ) );
		}

		/**
		 * Ignore an issue of the last scan until it changes (or always).
		 *
		 * ## OPTIONS
		 *
		 * <id>
		 * : The issue's id (see "scan issues").
		 *
		 * [--always]
		 * : Ignore it even when it changes.
		 */
		public function ignore( $args, $assoc ) {
			$this->here();
			$done = DoctorX_Hardening_Scan::ignore( (string) $args[0], empty( $assoc['always'] ) ? 'changed' : 'always' );
			if ( null === $done ) {
				WP_CLI::error( 'Another request is changing the list of ignored issues. Try again in two minutes.' );
			}
			if ( ! $done ) {
				WP_CLI::error( 'No issue with that id in the last scan.' );
			}
			WP_CLI::success( empty( $assoc['always'] ) ? 'Ignored until it changes.' : 'Ignored always.' );
		}

		/**
		 * Show an ignored issue again.
		 *
		 * ## OPTIONS
		 *
		 * <id>
		 * : The issue's id.
		 */
		public function unignore( $args, $assoc ) {
			$this->here();
			$done = DoctorX_Hardening_Scan::unignore( (string) $args[0] );
			if ( null === $done ) {
				WP_CLI::error( 'Another request is changing the list of ignored issues. Try again in two minutes.' );
			}
			if ( ! $done ) {
				WP_CLI::error( 'That issue was not ignored.' );
			}
			WP_CLI::success( 'Shown again.' );
		}

		/**
		 * Take over Wordfence's scan settings: the ticked checks, the daily scan and its hour, the alert level, the paths
		 * left out, the files outside WordPress's own folders and the ignored issues. Wordfence must be active. Without --yes nothing changes: it only says what
		 * would be taken over.
		 *
		 * ## OPTIONS
		 *
		 * [--yes]
		 * : Take the settings over.
		 *
		 * @subcommand import-wordfence
		 */
		public function import_wordfence( $args, $assoc ) {
			$this->here();
			$apply = ! empty( $assoc['yes'] );
			foreach ( DoctorX_Hardening_Scan::import_wordfence( ! $apply ) as $line ) {
				WP_CLI::log( $line );
			}
			if ( $apply ) {
				WP_CLI::success( 'Done.' );
			} else {
				WP_CLI::log( 'Nothing changed yet. Run it again with --yes to take these over.' );
			}
		}
	}

	WP_CLI::add_command( 'doctorx-hardening scan', 'DoctorX_Hardening_Scan_CLI' );
}
