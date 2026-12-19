<?php
/**
 * The security scan (Settings → Hardening → Scan): WordPress's own files, plugins, themes, malware signatures,
 * posts, comments, settings, administrators, old versions, weak passwords, disk space and what the web server shows.
 *
 * Off by default. "Scan now" (or "wp doctorx-hardening scan run") starts a scan at any time. Switched on, a scan
 * starts once a day at the hour the site sets. A scan runs in small steps by WP cron: each step works for about 15
 * seconds at most, keeps what it did in one database row and leaves the rest to the next step. Nothing runs while a
 * visitor waits. The scan never deletes or changes anything by itself: it lists what it found. Restoring a changed
 * WordPress file is a button, and a copy of the file is kept first.
 *
 * A new issue at or above the alert level is passed once per scan to the action doctorx_hardening_security_event
 * (the plugin's alerts send it). The scan sends no mail itself.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Scan {

	/** Settings (small, loaded with the site's other settings). */
	const OPTION = 'doctorx_hardening_scan';

	/** The scan under way: one row, rewritten at each step. */
	const STATE = 'doctorx_hardening_scan_state';

	/** What the last finished scan found. */
	const ISSUES = 'doctorx_hardening_scan_issues';

	/** Issues the owner chose to ignore (id => how, sig, at, what). */
	const IGNORED = 'doctorx_hardening_scan_ignored';

	/** Administrators given their role through WordPress (see admins check), and since when that is known. */
	const ADMINS = 'doctorx_hardening_scan_admins';

	/** How the visitor's address read on the Scan screen, the last time an administrator opened it. */
	const SEEN = 'doctorx_hardening_scan_seen';

	/** A short lock, so two steps never run at once. */
	const LOCK = 'doctorx_hardening_scan_lock';

	/**
	 * The gate around the lock (see gate()): a lock of WordPress's own upgrader, kept in the option of this name with
	 * ".lock" after it.
	 */
	const GATE = 'doctorx_hardening_scan_gate';

	/** The scan stopped last (its run id): a step at work when Stop was pressed can never bring it back (see stop()). */
	const STOPPED = 'doctorx_hardening_scan_stopped';

	/**
	 * The scan that ended without saving its results (its run, when it began and ended, what started it): steps that
	 * ended while it wrote them, see step(). Shown on the Scan screen until a scan finishes.
	 */
	const FAILED = 'doctorx_hardening_scan_failed';

	/**
	 * The alerts of the saved results, and the mail of a scan that could not save them: sent, or being sent since when
	 * (see tell()). key => { at, done, tries }.
	 */
	const TOLD = 'doctorx_hardening_scan_told';

	/** User meta: when an administrator last signed in (kept while the admins list is kept). */
	const SIGNED = 'doctorx_hardening_scan_signed_in';

	/** Cron: the daily start. */
	const HOOK = 'doctorx_hardening_scan_daily';

	/** Cron: the next step. */
	const STEP = 'doctorx_hardening_scan_step';

	/** Cron: alerts whose request ended while it sent them go again (see tell()). */
	const TELL = 'doctorx_hardening_scan_tell';

	/** Settings → Hardening tab. */
	const TAB = 'scan';

	/** Seconds a step may work (a step stops at its next file after that). */
	const STEP_SECONDS = 15;

	/** Issues kept from one scan. */
	const MAX_ISSUES = 1000;

	/** A lock older than this was left by a step that died: the next step takes it over. */
	const LOCK_AGE = 120;

	/** Seconds a write of the results, of the ignored issues or of the alerts sent waits for the gate (see gate()). */
	const GATE_WAIT = 5;

	/** A scan whose last step is older than this is started again. */
	const STALE = 6 * HOUR_IN_SECONDS;

	/** Memory one step may add to what its request already used when the step began. */
	const STEP_MEMORY = 96 * MB_IN_BYTES;

	/** A step that could not move on: the next one tries again after this many seconds, with no kick. */
	const WAIT = 5 * MINUTE_IN_SECONDS;

	/** Steps in a row that could not move on before the scan ends with what it has, saying why. */
	const WAIT_TRIES = 12;

	/**
	 * Steps that ended in one check without letting the lock go (PHP stopped them, or they ran past the lock's two
	 * minutes and another step took it over) before the scan goes on without that check.
	 */
	const DEAD_TRIES = 3;

	/** @var array|null Settings read in this request. */
	private static $settings = null;

	/** @var string The lock this request holds ('' when none): when it was taken, and a mark of its own. */
	private static $held = '';

	/** @var bool The step under way took the lock over from a step that ended without letting it go. */
	private static $took = false;

	/** @var bool A loopback to wp-cron.php is due at shutdown. */
	private static $kick = false;

	/** @var int Memory in use when this step began (0: no step began in this request). */
	private static $mem_base = 0;

	/** @var int Memory this step may add. */
	private static $mem_allow = 0;

	/** @var bool A memory check of this step found too little room. */
	private static $mem_short = false;

	/**
	 * @var array|false|null The ignored issues, read once in a step when the list of issues is full (false: in a step,
	 *                       not read yet; null: not in a step).
	 */
	private static $step_ignored = null;

	/** The levels, and the numbers Wordfence gives them. */
	const LEVELS = array(
		'low'      => 25,
		'medium'   => 50,
		'high'     => 75,
		'critical' => 100,
	);

	/* ------------------------------------------------------------------ settings */

	/** @return array The settings, with nothing switched on. */
	public static function defaults() {
		return array(
			'on'        => 0,
			'hour'      => 3,
			'ticks'     => array_values( array_diff( array_keys( DoctorX_Hardening_Scan_Checks::labels() ), array( 'gsb' ) ) ),
			'alert'     => '',
			'leave_out' => '',
			'outside'   => 0,
		);
	}

	/**
	 * The saved settings. Read from the options WordPress has already loaded: a site where this was never saved pays
	 * no query.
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
		$s     = array_merge( self::defaults(), $saved );
		$s['on']        = empty( $s['on'] ) ? 0 : 1;
		$s['hour']      = max( 0, min( 23, (int) $s['hour'] ) );
		$s['ticks']     = array_values( array_intersect( (array) $s['ticks'], array_keys( DoctorX_Hardening_Scan_Checks::labels() ) ) );
		$s['alert']     = isset( self::LEVELS[ $s['alert'] ] ) ? (string) $s['alert'] : '';
		$s['leave_out'] = (string) $s['leave_out'];
		$s['outside']   = empty( $s['outside'] ) ? 0 : 1;
		self::$settings = $s;
		return $s;
	}

	/**
	 * Save settings (the daily start follows at once).
	 *
	 * @param array $s Settings to change.
	 */
	public static function save( array $s ) {
		$s = array_intersect_key( array_merge( self::settings(), $s ), self::defaults() );
		update_option( self::OPTION, $s, true );
		if ( ! in_array( 'admins', (array) $s['ticks'], true ) ) {
			delete_option( self::ADMINS ); // No list of administrators is kept while that check is off.
		}
		self::$settings = null;
		self::schedule();
	}

	/** Forget what was read in this request (a check that changes the row). */
	public static function forget() {
		self::$settings = null;
	}

	/**
	 * Read the settings and the ignored issues again at the start of each step: another request may have saved them
	 * since this one read them (Settings, while a scan run with WP-CLI, or a long WP-Cron request, goes on). WordPress
	 * keeps the options it read in its cache for the whole request, so they are read again from where every request
	 * finds them: the database, or a cache shared by all requests (an object cache), which holds what another one
	 * saved. Each step then goes by the settings as they are now, and two that run one after the other never go by
	 * two different ones (see step()).
	 */
	private static function reread() {
		self::$settings = null;
		self::fresh( self::OPTION );
		self::fresh( self::IGNORED );
		if ( wp_using_ext_object_cache() ) {
			wp_cache_get( 'alloptions', 'options', true );
		} else {
			wp_cache_delete( 'alloptions', 'options' );
		}
	}

	/**
	 * Does the scan run on this site? On a network the files are shared, so it runs on the main site only.
	 *
	 * @return bool
	 */
	public static function here() {
		return ! is_multisite() || is_main_site();
	}

	/* ------------------------------------------------------------------ hooks */

	public static function init() {
		add_action( self::HOOK, array( __CLASS__, 'start_scheduled' ), 10, 2 );
		add_action( self::STEP, array( __CLASS__, 'step_cron' ) );
		add_action( self::TELL, array( __CLASS__, 'tell' ) );
		add_action( 'doctorx_hardening_daily', array( __CLASS__, 'schedule' ) );
		add_action( 'doctorx_hardening_daily', array( __CLASS__, 'carry_on' ) );
		$all = wp_load_alloptions();
		if ( isset( $all[ self::ADMINS ] ) ) {
			// Only once a scan has listed the administrators: a role given through WordPress is remembered, and when
			// an administrator signs in. Nothing is added to an ordinary page view.
			add_action( 'set_user_role', array( __CLASS__, 'role_given' ), 10, 2 );
			add_action( 'add_user_role', array( __CLASS__, 'role_given' ), 10, 2 );
			add_action( 'granted_super_admin', array( __CLASS__, 'super_given' ) );
			add_action( 'wp_login', array( __CLASS__, 'signed_in' ), 10, 2 );
		}
	}

	/** The daily start: at the set hour while switched on, gone while off. */
	public static function schedule() {
		$s    = self::settings();
		$next = wp_next_scheduled( self::HOOK );
		if ( ! $s['on'] || ! self::here() ) {
			if ( $next ) {
				wp_clear_scheduled_hook( self::HOOK );
			}
			return;
		}
		$at = self::next_at( time(), $s['hour'] );
		if ( $next && (int) wp_date( 'G', $next ) === $s['hour'] ) {
			return;
		}
		wp_clear_scheduled_hook( self::HOOK );
		wp_schedule_event( $at, 'daily', self::HOOK );
	}

	/**
	 * A scan under way with no step asked for goes on. A step of the version before asked for none should it end
	 * badly: one that ended (on an error, or at a limit of the server) left its scan with no next step, and one that
	 * ended after it wrote its results left them with their new issues not told (see old_row()). Such a scan is
	 * carried on, never left until it is six hours old and then begun again. A scan under way under this version
	 * always has a step asked for (see step_cron() and run_all()).
	 *
	 * @return bool True when a step was asked for.
	 */
	public static function carry_on() {
		if ( ! self::here() || ! self::state() || wp_next_scheduled( self::STEP ) ) {
			return false;
		}
		self::next_step();
		return true;
	}

	/**
	 * The next moment at the hour, in the site's own time.
	 *
	 * @param int $now  The moment.
	 * @param int $hour 0 to 23.
	 * @return int
	 */
	public static function next_at( $now, $hour ) {
		$at = ( new DateTimeImmutable( '@' . (int) $now ) )->setTimezone( wp_timezone() )->setTime( (int) $hour, 7 );
		if ( $at->getTimestamp() <= (int) $now ) {
			$at = $at->modify( '+1 day' )->setTime( (int) $hour, 7 );
		}
		return $at->getTimestamp();
	}

	/**
	 * The daily event.
	 *
	 * @param string $why   'again' when the daily scan was put off while a step of a stopped scan ended.
	 * @param int    $since When it was put off.
	 */
	public static function start_scheduled( $why = '', $since = 0 ) {
		if ( ! self::settings()['on'] || ! self::here() || self::carry_on() ) {
			return;
		}
		$row = 'again' === $why && (int) $since > 0 ? self::issues() : array();
		if ( isset( $row['started'] ) && (int) $row['started'] >= (int) $since ) {
			// A scan started since then has finished (Scan now, or WP-CLI): the day has its scan.
			return;
		}
		$r = self::start( 'schedule' );
		if ( true === $r ) {
			self::step_cron();
		} elseif ( 'busy' === $r ) {
			// A step of a scan stopped a moment ago is still at work: the daily scan starts once it is done.
			// Put off again: it keeps the time it was first put off, so a scan that starts and finishes in between counts.
			wp_schedule_single_event( time() + self::LOCK_AGE, self::HOOK, array( 'again', (int) $since > 0 ? (int) $since : time() ) );
		}
	}

	/** A cron step: work, then ask for the next step when there is more. */
	public static function step_cron() {
		$safety = 0;
		if ( ! wp_next_scheduled( self::STEP ) && self::state() ) {
			// Should this request end before it asks for the next step (PHP stopped on an error, or at a time or
			// memory limit of the server), a step comes again in five minutes: a scan is never left with no next step.
			$safety = time() + self::WAIT;
			wp_schedule_single_event( $safety, self::STEP );
		}
		$r = self::step();
		if ( 'more' === $r || 'busy' === $r ) {
			self::next_step( 'busy' === $r ? self::LOCK_AGE : 0 );
		} elseif ( 'wait' === $r ) {
			self::next_step( self::WAIT );
		} elseif ( $safety && ! self::state() ) {
			// The scan ended, or was stopped, as this step began: the step asked for in case it ended badly has
			// nothing left to do.
			wp_unschedule_event( $safety, self::STEP );
		}
	}

	/**
	 * The next step is asked for now (or later), and a request to the site's own wp-cron.php is sent once this one
	 * ends, so a scan at a quiet hour does not wait for a visitor.
	 *
	 * @param int $later Seconds from now.
	 */
	public static function next_step( $later = 0 ) {
		wp_clear_scheduled_hook( self::STEP );
		wp_schedule_single_event( time() + (int) $later, self::STEP );
		if ( 0 === (int) $later && ! self::$kick && ! ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			self::$kick = true;
			add_action( 'shutdown', array( __CLASS__, 'kick' ), PHP_INT_MAX );
		}
	}

	/**
	 * At the end of this request: ask the site's own wp-cron.php to run the next step (not waited for), as WordPress's
	 * own spawn_cron() does. wp-cron.php runs only when the key it is sent is the lock WordPress keeps, so the lock is
	 * set to the key first. While another cron run holds the lock, nothing is sent: the step waits for the next run.
	 */
	public static function kick() {
		$now  = microtime( true );
		$lock = (float) get_transient( 'doing_cron' );
		if ( $lock > $now - WP_CRON_LOCK_TIMEOUT && $lock < $now + 10 * MINUTE_IN_SECONDS ) {
			return;
		}
		$key = sprintf( '%.22F', $now );
		set_transient( 'doing_cron', $key );
		wp_remote_post(
			add_query_arg( 'doing_wp_cron', $key, site_url( 'wp-cron.php' ) ),
			array(
				'timeout'   => 0.01,
				'blocking'  => false,
				'sslverify' => false, // The site's own address, as WordPress's own spawn_cron() asks it.
			)
		);
	}

	/* ------------------------------------------------------------------ the scan */

	/** @return array|null The scan under way. */
	public static function state() {
		self::fresh( self::STATE );
		$st = get_option( self::STATE, null );
		if ( ! is_array( $st ) || ! isset( $st['todo'] ) ) {
			return null;
		}
		if ( isset( $st['run'] ) ) {
			self::fresh( self::STOPPED );
			if ( (string) get_option( self::STOPPED, '' ) === (string) $st['run'] ) {
				return null; // Stopped: a step saved it again in the same moment (see stop()).
			}
		}
		return $st;
	}

	/**
	 * Start a scan (none starts while one is under way, unless that one stopped long ago).
	 *
	 * The new scan is written only while no step is at work: a step of a scan stopped a moment ago could otherwise
	 * save that scan over it (see keep()). Such a step ends within its time (see step_seconds()), so it is waited for.
	 *
	 * @param string $by 'schedule', 'button' or 'cli'.
	 * @return bool|string True: a scan was started. False: one is under way, or the scan does not run on this site.
	 *                     'busy': a step of a scan stopped a moment ago is still at work (try again in a minute).
	 */
	public static function start( $by ) {
		if ( ! self::here() ) {
			return false;
		}
		$until = microtime( true ) + self::step_seconds() + 5;
		while ( true ) {
			$was = self::state();
			if ( $was && (int) $was['last'] > time() - self::STALE ) {
				return false;
			}
			if ( self::lock() ) {
				break;
			}
			if ( microtime( true ) >= $until ) {
				return 'busy';
			}
			usleep( 250000 );
		}
		// Another request may have started one while this one waited for the lock.
		$was = self::state();
		if ( $was && (int) $was['last'] > time() - self::STALE ) {
			self::unlock();
			return false;
		}
		update_option( self::STATE, self::begun( $by, self::todo_now() ), false );
		self::unlock();
		return true;
	}

	/** @return string[] The checks ticked in Settings, in the order they run. */
	private static function todo_now() {
		return array_values( array_intersect( array_keys( DoctorX_Hardening_Scan_Checks::labels() ), (array) self::settings()['ticks'] ) );
	}

	/**
	 * A scan at its beginning.
	 *
	 * @param string   $by   'schedule', 'button' or 'cli'.
	 * @param string[] $todo The checks it runs.
	 * @return array
	 */
	private static function begun( $by, array $todo ) {
		return array(
			'run'     => self::rand_id(),
			'by'      => sanitize_key( $by ),
			'started' => time(),
			'last'    => time(),
			'steps'   => 0,
			'todo'    => array_values( $todo ),
			'i'       => 0,
			'cur'     => array(),
			'found'   => array(),
			'more'    => 0,
			'notes'   => array(),
			'skipped' => 0,
			'files'   => 0,
			'clean'   => array(),
			'hosts'   => array(),
			'sk'      => self::scan_key(),
		);
	}

	/** @return string A new id of 12 letters and digits, one no filter can fix (a scan's, or a lock's). */
	private static function rand_id() {
		try {
			return bin2hex( random_bytes( 6 ) );
		} catch ( \Exception $e ) {
			return substr( str_replace( '-', '', wp_generate_uuid4() ), 0, 12 );
		}
	}

	/**
	 * What the walks through the files go by (Settings): what is left out of the scan, and whether the other folders
	 * in the WordPress folder are read. A scan under way starts again when it changes (see step()).
	 *
	 * @return string
	 */
	private static function scan_key() {
		$s = self::settings();
		return md5( $s['leave_out'] . '|' . $s['outside'] );
	}

	/**
	 * Stop the scan under way (what it found so far is not kept). It is read, marked stopped and cleared inside the
	 * gate, as a step saves (see as_ours()): a step at work now finds it gone before it saves anything, and ends (see
	 * keep()), while a step that finished the whole scan a moment before keeps what it found, as it was done, and a
	 * WP-CLI run that waited for its turn says so (see run_all()). Should the gate not be had (only a request that
	 * died in it holds it over five seconds), a step that saves in the very same moment still finds the scan stopped,
	 * so no step carries it on and it is not shown as under way (see state()). A scan started right after waits for
	 * that step to end (see start()).
	 *
	 * @return bool True when a scan under way was stopped, false when none was (it had just finished, or was stopped
	 *              already).
	 */
	public static function stop() {
		$gate = self::gate( self::GATE_WAIT );
		$st   = self::state();
		if ( $st && isset( $st['run'] ) ) {
			update_option( self::STOPPED, (string) $st['run'], false );
		}
		delete_option( self::STATE );
		if ( $gate ) {
			self::ungate();
		}
		wp_clear_scheduled_hook( self::STEP );
		return (bool) $st;
	}

	/** @return float Seconds a step may work. */
	public static function step_seconds() {
		/**
		 * Seconds one scan step may work (2 to 20).
		 *
		 * @param int $seconds 15.
		 */
		$sec = (float) apply_filters( 'doctorx_hardening_scan_step_seconds', self::STEP_SECONDS );
		$max = (int) ini_get( 'max_execution_time' );
		if ( $max > 0 ) {
			$sec = min( $sec, $max / 2 );
		}
		return max( 2.0, min( 20.0, $sec ) );
	}

	/**
	 * A step begins: PHP's memory limit is raised as WordPress raises it for its own heavy work (to
	 * WP_MAX_MEMORY_LIMIT, 256 MB unless the site sets it), and the memory already in use is noted, so the step is
	 * measured by what it adds. A site whose pages already use more than 96 MB still gets its scan.
	 */
	public static function mem_start() {
		wp_raise_memory_limit( 'doctorx_hardening_scan' );
		/**
		 * Memory one scan step may add to what its request already used when the step began.
		 *
		 * @param int $bytes 96 MB.
		 */
		self::$mem_allow = max( 0, (int) apply_filters( 'doctorx_hardening_scan_step_memory', self::STEP_MEMORY ) );
		self::$mem_base  = memory_get_usage();
		self::$mem_short = false;
	}

	/**
	 * The step has room for more work: it added less than 96 MB since it began, and the memory PHP holds stays under
	 * 60% of its limit (when there is one), which leaves room for a large folder list or checksum file read at once.
	 *
	 * @return bool
	 */
	public static function memory_ok() {
		$use   = memory_get_usage();
		$limit = wp_convert_hr_to_bytes( (string) ini_get( 'memory_limit' ) );
		$ok    = ! ( $limit > 0 && memory_get_usage( true ) >= (int) ( $limit * 0.6 ) );
		if ( $ok ) {
			$allow = self::$mem_base > 0 ? self::$mem_allow : self::STEP_MEMORY;
			$ok    = $use - self::$mem_base < $allow;
		}
		if ( ! $ok ) {
			self::$mem_short = true;
		}
		return $ok;
	}

	/** @return bool A memory check of the last step found too little room. */
	public static function memory_short() {
		return self::$mem_short;
	}

	/**
	 * One step of the scan under way.
	 *
	 * @param float $seconds Seconds to work (0: the usual).
	 * @return string 'more' (call again), 'done', 'busy' (another step runs), 'idle' (no scan under way), 'wait' (the
	 *                step could not move on: try again in five minutes, not at once).
	 */
	public static function step( $seconds = 0.0 ) {
		self::mem_start();
		self::$took = false;
		if ( ! self::lock() ) {
			return 'busy';
		}
		self::reread();
		self::admins_off();
		$st = self::state();
		if ( ! $st ) {
			self::unlock();
			return 'idle';
		}
		// The check the step before was in (should it have ended without letting the lock go, see below).
		$was_in = isset( $st['todo'][ $st['i'] ] ) ? (string) $st['todo'][ $st['i'] ] : '';
		$again  = false;
		// A check turned off in Settings since the scan began is left out from here on: the one under way too, with
		// what it found and counted so far. One that ran already keeps what it found, and so does one that a check
		// begun already left part of its work to (see counted_on()).
		$ticks = (array) self::settings()['ticks'];
		$todo  = array();
		foreach ( array_values( (array) $st['todo'] ) as $n => $check ) {
			if ( $n < (int) $st['i'] || in_array( $check, $ticks, true ) || self::counted_on( $st, $check ) ) {
				$todo[] = $check;
				continue;
			}
			if ( (int) $st['i'] === $n ) {
				$st['cur'] = array();
				unset( $st['wait'], $st['dead'] ); // The tries to move on, and the steps that ended in it, were its own.
			}
			self::drop( $st, $check );
		}
		$st['todo'] = $todo;
		if ( ! isset( $st['sk'] ) ) {
			// Begun by an older version: it goes on with what is set now.
			$st['sk'] = self::scan_key();
		} elseif ( self::scan_key() !== $st['sk'] ) {
			if ( ! array_intersect( $todo, DoctorX_Hardening_Scan_Checks::WALKS ) ) {
				// None of its checks goes through the files (none ran, none is under way and none is still to run):
				// nothing it found went by those settings.
				$st['sk'] = self::scan_key();
			} else {
				// What is left out of the scan, or whether the other folders are read (Settings), changed while it
				// ran: what it found and what its walks keep in mind went by the old settings (a file could be read
				// twice, or by no walk), so it starts again from the first check, as a new scan would: with the
				// checks ticked now, those ticked since it began too.
				$again = true;
				$st    = array_merge(
					self::begun( (string) $st['by'], self::todo_now() ),
					array(
						'run'     => isset( $st['run'] ) ? (string) $st['run'] : '',
						'started' => (int) $st['started'],
						'steps'   => (int) $st['steps'],
						'again'   => ( isset( $st['again'] ) ? (int) $st['again'] : 0 ) + 1,
						'over'    => time(),
					),
					// The first pass listed the administrators for the first time: the second one says so too.
					empty( $st['af'] ) ? array() : array( 'af' => 1 )
				);
			}
		}
		if ( self::$took ) {
			// The step before ended without letting the lock go: PHP stopped it (on an error, or at a time or memory
			// limit of the server) in the check it was at, or it ran past the lock's two minutes. After three such ends
			// in one check, the scan goes on without it. Not counted when that check was turned off since, or the scan
			// started again: the step ended in a check this scan no longer runs.
			if ( ! $again && ( isset( $st['todo'][ $st['i'] ] ) ? (string) $st['todo'][ $st['i'] ] : '' ) === $was_in ) {
				$st['dead'] = ( isset( $st['dead'] ) ? (int) $st['dead'] : 0 ) + 1;
				if ( $st['dead'] >= self::DEAD_TRIES && isset( $st['todo'][ $st['i'] ] ) ) {
					self::note( $st, (string) $st['todo'][ $st['i'] ], 'not', __( 'Stopped part way: three steps in a row ended in this check before it could finish (PHP stopped them, on an error or at a time or memory limit of the server, or they ran over two minutes), so the scan went on without it.', 'doctorx-hardening' ) );
					++$st['i'];
					$st['cur'] = array();
					unset( $st['dead'], $st['wait'] );
				} elseif ( $st['dead'] >= self::DEAD_TRIES ) {
					// Every check is done: the three steps ended while the scan wrote its results. Trying again would
					// end the same way, so the scan ends here, the results it had are kept (see kept()), and it says
					// why.
					return self::failed_end( $st );
				}
			}
			// Saved before the work begins, counted or not: should this step end the same way, the next one finds the
			// check it was at (in the list without a check turned off since, or in the scan begun again) and counts it.
			if ( ! self::keep( $st ) ) {
				return self::left();
			}
		}
		$until              = microtime( true ) + ( $seconds > 0 ? (float) $seconds : self::step_seconds() );
		self::$step_ignored = false;
		// Issues may have been ignored since the last step: the least serious one kept is found again (see add()).
		unset( $st['floor'] );
		++$st['steps'];
		$i0   = $st['i'];
		$cur0 = isset( $st['cur'] ) ? $st['cur'] : array();
		$done = false;
		$ran  = false;
		while ( true ) {
			if ( ! isset( $st['todo'][ $st['i'] ] ) ) {
				if ( ! self::finish( $st ) ) {
					return self::left();
				}
				$done = true;
				break;
			}
			if ( microtime( true ) >= $until || ! self::memory_ok() ) {
				break;
			}
			$check = (string) $st['todo'][ $st['i'] ];
			$ran   = true;
			try {
				$next = DoctorX_Hardening_Scan_Checks::run( $check, $st, $until );
			} catch ( \Throwable $e ) {
				// A check that fails (on a file or folder it could not read, as a rule) never stops the scan: it is
				// named in the results with what went wrong, and the scan goes on with the next one.
				/* translators: %s: the error */
				self::note( $st, $check, 'not', sprintf( __( 'Stopped part way: this check failed (%s), so the scan went on without it.', 'doctorx-hardening' ), wp_strip_all_tags( substr( $e->getMessage(), 0, 300 ) ) ) );
				$next = true;
			}
			unset( $st['dead'] ); // The check came back: the steps that ended in it are no longer counted.
			if ( $next ) {
				++$st['i'];
				$st['cur'] = array();
			}
			$st['last'] = time();
			if ( ! self::keep( $st ) ) {
				return self::left();
			}
		}
		if ( ! $done && $st['i'] === $i0 && ( isset( $st['cur'] ) ? $st['cur'] : array() ) === $cur0 ) {
			// Nothing moved: memory was short, or one check took the whole step. Asking again at once would ask
			// again and again, so the next step waits five minutes. After an hour of this, the check that cannot
			// move on is left and the scan goes on with the next one; only when no check could even begin (the
			// site had no free memory) does the scan end with what it has.
			$st['wait'] = empty( $st['wait'] ) ? 1 : (int) $st['wait'] + 1;
			$st['last'] = time();
			if ( $st['wait'] < self::WAIT_TRIES ) {
				if ( ! self::keep( $st ) ) {
					return self::left();
				}
				self::$step_ignored = null;
				self::unlock();
				return 'wait';
			}
			$st['wait'] = 0;
			if ( ! $ran && self::$mem_short ) {
				$why = __( 'Not checked: the site did not have enough free memory for the scan.', 'doctorx-hardening' );
				for ( $n = (int) $st['i']; isset( $st['todo'][ $n ] ); $n++ ) {
					self::note( $st, (string) $st['todo'][ $n ], 'not', $why );
				}
				if ( ! self::finish( $st ) ) {
					return self::left();
				}
				$done = true;
			} else {
				$why = self::$mem_short
					? __( 'Stopped part way: the site did not have enough free memory for this check, so the scan went on without it.', 'doctorx-hardening' )
					: __( 'Stopped part way: this check could not move on in the time a step may run, so the scan went on without it.', 'doctorx-hardening' );
				self::note( $st, (string) $st['todo'][ $st['i'] ], 'not', $why );
				++$st['i'];
				$st['cur'] = array();
				if ( ! self::keep( $st ) ) {
					return self::left();
				}
			}
		} elseif ( ! $done && ! empty( $st['wait'] ) ) {
			$st['wait'] = 0;
			if ( ! self::keep( $st ) ) {
				return self::left();
			}
		}
		self::$step_ignored = null;
		self::unlock();
		return $done ? 'done' : 'more';
	}

	/**
	 * Is the scan under way still the one this step works on? Not when Stop was pressed while the step worked, or
	 * when the step ran so long that another took its lock over: it then saves nothing (see keep()).
	 *
	 * @param array $st The state.
	 * @return bool
	 */
	private static function ours( array $st ) {
		if ( ! self::mine() ) {
			return false; // This step ran past the lock's two minutes and another took it over: that one goes on.
		}
		$now = self::state();
		return null !== $now && ( isset( $now['run'] ) ? (string) $now['run'] : '' ) === ( isset( $st['run'] ) ? (string) $st['run'] : '' );
	}

	/**
	 * Save the state of the scan this step works on, unless it is no longer the one under way (see ours()).
	 *
	 * @param array $st The state.
	 * @return bool Saved.
	 */
	private static function keep( array $st ) {
		return self::as_ours(
			$st,
			static function () use ( $st ) {
				update_option( self::STATE, $st, false );
			}
		);
	}

	/**
	 * Write, inside the gate, what this step saves, unless the scan under way is no longer the one it works on (see
	 * ours()): no other step can take the lock over between the look and the write.
	 *
	 * @param array    $st    The state.
	 * @param callable $write Writes.
	 * @return bool Written.
	 */
	private static function as_ours( array $st, $write ) {
		// Not had in five seconds (only a request that died in it holds it that long, until its two minutes): written as
		// before the gate, as ours() still holds. Restore and the ignored issues never write without it.
		$gate = self::gate( self::GATE_WAIT );
		$ours = self::ours( $st );
		if ( $ours ) {
			call_user_func( $write );
		}
		if ( $gate ) {
			self::ungate();
		}
		return $ours;
	}

	/** @return string The step ends without saving, as its scan was stopped, or another step took its lock over. */
	private static function left() {
		self::$step_ignored = null;
		if ( self::unlock() && self::state() ) {
			// A scan is under way all the same (it could not be read a moment ago, or another took this one's place):
			// its next step need not wait for the lock to grow old.
			self::next_step();
		}
		return 'idle';
	}

	/**
	 * Did a check of the scan under way, one that ran or is part way, leave some of its work to this one? It then
	 * runs even when it was turned off since: what the other check left to it is read nowhere else.
	 *
	 * @param array  $st    The state.
	 * @param string $check The check.
	 * @return bool
	 */
	private static function counted_on( array $st, $check ) {
		$todo = array_values( (array) $st['todo'] );
		foreach ( DoctorX_Hardening_Scan_Checks::LEAVES_TO as $by => $to ) {
			$at = array_search( $by, $todo, true );
			if ( false !== $at && in_array( $check, $to, true ) && ( $at < (int) $st['i'] || ( (int) $st['i'] === $at && ! empty( $st['cur'] ) ) ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Leave a check out of the scan under way, with what it found and counted so far.
	 *
	 * @param array  $st    The state.
	 * @param string $check The check.
	 */
	private static function drop( array &$st, $check ) {
		unset( $st['notes'][ $check ] );
		foreach ( $st['found'] as $id => $issue ) {
			if ( $check === $issue['check'] ) {
				unset( $st['found'][ $id ] );
			}
		}
		// Its issues left out of a full list are no longer counted. Those of other checks it pushed out of the list
		// stay out, and stay counted (see add()): the next scan finds them again.
		if ( isset( $st['mo'][ $check ] ) ) {
			$st['more'] = max( 0, (int) $st['more'] - (int) $st['mo'][ $check ] );
			unset( $st['mo'][ $check ] );
		}
		if ( 'malware' === $check ) {
			// Only the malware check counts the files it read, and those too large to read.
			$st['files']   = 0;
			$st['skipped'] = 0;
		}
		// The sites its content links to (see DoctorX_Hardening_Scan_Checks::content()), unless another check found them too.
		$links = isset( $st['hosts']['links'] ) ? (array) $st['hosts']['links'] : array();
		foreach ( $links as $host => $by ) {
			if ( is_array( $by ) && isset( $by[ $check ] ) ) {
				unset( $by[ $check ] );
				if ( $by ) {
					$st['hosts']['links'][ $host ] = $by;
				} else {
					unset( $st['hosts']['links'][ $host ] );
				}
			}
		}
	}

	/**
	 * Run the whole scan here, step after step (WP-CLI).
	 *
	 * @param callable|null $tell Called after each step with the state.
	 * @return string The last step's answer.
	 */
	public static function run_all( $tell = null ) {
		$st     = self::state();
		$run    = $st && isset( $st['run'] ) ? (string) $st['run'] : '';
		$again  = $st && isset( $st['again'] ) ? (int) $st['again'] : 0;
		$r      = 'more';
		$safety = 0;
		for ( $n = 0; $n < 5000 && ( 'more' === $r || 'busy' === $r ); $n++ ) {
			if ( $n > 0 && function_exists( 'wp_cache_supports' ) && wp_cache_supports( 'flush_runtime' ) ) {
				// Each step here is measured from the memory in use when it begins, so what WordPress keeps in its
				// own cache from step to step (posts, comments, options read) is let go first.
				wp_cache_flush_runtime();
			}
			$at = '' !== $run ? wp_next_scheduled( self::STEP ) : time() + self::WAIT;
			if ( ! $at || $at < time() + self::WAIT / 2 ) {
				// Should this run be ended before the scan is (the command stopped, or PHP stopped on an error or at
				// a limit of the server), WP-Cron carries the scan on five minutes later.
				wp_clear_scheduled_hook( self::STEP );
				$safety = time() + self::WAIT;
				wp_schedule_single_event( $safety, self::STEP );
			}
			$r   = self::step();
			$now = '' !== $run ? self::state() : null;
			if ( $now && isset( $now['run'] ) && $run === (string) $now['run'] ) {
				// The scan starts again (see step()) when what it reads is changed in Settings while it runs.
				$again = max( $again, isset( $now['again'] ) ? (int) $now['again'] : 0 );
				if ( 'idle' === $r ) {
					// This run's step ran past the lock's two minutes and another took its turn over (see left()), or
					// the scan could not be read a moment ago: the scan goes on, and this run waits for its turn again.
					$r = 'busy';
				}
			}
			if ( 'busy' === $r ) {
				sleep( 2 );
			}
			if ( $tell && 'more' === $r ) {
				call_user_func( $tell, self::state() );
			}
		}
		if ( 'wait' === $r ) {
			self::next_step( self::WAIT );
		} elseif ( 'more' === $r ) {
			// The steps one run here may take are used up: the scan goes on by itself (WP-Cron).
			self::next_step();
		} elseif ( $safety && ! self::state() ) {
			// The scan ended, or was stopped, here or in another request: the step asked for in case this run ended
			// badly has nothing left to do.
			wp_unschedule_event( $safety, self::STEP );
		}
		if ( 'idle' === $r && '' !== $run ) {
			// A step in another request (WP-Cron) may have finished it while this one waited for its turn: the results
			// are those of its last start (it may have started again since this run last looked, never fewer times),
			// it did not end without saving them (see failed_end()), and it was not stopped (a step, this run's own
			// too, may have started it again just before, which this run then never saw).
			self::fresh( self::ISSUES );
			self::fresh( self::FAILED );
			self::fresh( self::STOPPED );
			$row  = self::issues();
			$fail = self::failed();
			if ( isset( $row['run'] ) && $run === (string) $row['run'] && ( isset( $row['again'] ) ? (int) $row['again'] : 0 ) >= $again && ! ( isset( $fail['run'] ) && $run === (string) $fail['run'] ) && (string) get_option( self::STOPPED, '' ) !== $run ) {
				$r = 'done';
			}
		}
		return $r;
	}

	/**
	 * Add an issue to the scan under way.
	 *
	 * @param array  $st    The state.
	 * @param string $check The check's id.
	 * @param string $level low, medium, high or critical.
	 * @param string $where The file, address or item.
	 * @param string $what  What was found, in plain words.
	 * @param string $fix   How to put it right, in plain words.
	 * @param string $sig   What it is now, so "ignore until it changes" knows when it changed.
	 * @param string $repair '' or 'core' (the file can be restored from WordPress.org).
	 * @param string $kind  Tells two issues of one check about one item apart.
	 */
	public static function add( array &$st, $check, $level, $where, $what, $fix, $sig = '', $repair = '', $kind = '' ) {
		$id = self::issue_id( $check, $kind, $where );
		if ( isset( $st['found'][ $id ] ) ) {
			return;
		}
		$issue = array(
			'id'     => $id,
			'check'  => (string) $check,
			'level'  => isset( self::LEVELS[ $level ] ) ? $level : 'medium',
			'where'  => (string) $where,
			'what'   => (string) $what,
			'fix'    => (string) $fix,
			'sig'    => '' === (string) $sig ? md5( $what ) : (string) $sig,
			'repair' => (string) $repair,
		);
		if ( count( $st['found'] ) >= self::MAX_ISSUES ) {
			// The list is full: a more serious issue takes the place of the least serious one kept (an ignored one
			// first, then the last of the lowest level), so a long run of small ones can never push a backdoor out
			// of the list, and ignoring issues makes room. What is left out is counted, but not an ignored issue.
			// The ignored list is read once in a step (a site where every file is infected adds thousands here).
			if ( false === self::$step_ignored ) {
				self::$step_ignored = self::ignored();
			}
			$ignored = is_array( self::$step_ignored ) ? self::$step_ignored : self::ignored();
			$rank    = self::rank( $issue, $ignored );
			$out     = '';
			if ( ! isset( $st['floor'] ) || $rank > (int) $st['floor'] ) {
				$st['floor'] = PHP_INT_MAX;
				foreach ( $st['found'] as $key => $one ) {
					$one_rank = self::rank( $one, $ignored );
					if ( $one_rank <= $st['floor'] ) {
						$st['floor'] = $one_rank;
						$out         = $key;
					}
				}
			}
			if ( $rank <= (int) $st['floor'] ) {
				if ( $rank > 0 ) {
					self::left_out( $st, (string) $check );
				}
				return;
			}
			if ( $st['floor'] > 0 ) {
				self::left_out( $st, (string) $st['found'][ $out ]['check'] );
			}
			unset( $st['found'][ $out ] );
			$st['found'][ $id ] = $issue;
			$st['floor']        = self::lowest( $st['found'], $ignored );
			return;
		}
		unset( $st['floor'] );
		$st['found'][ $id ] = $issue;
	}

	/**
	 * An issue left out of the full list is counted, and so is the check it belongs to (see drop()).
	 *
	 * @param array  $st    The state.
	 * @param string $check The check of the issue left out.
	 */
	private static function left_out( array &$st, $check ) {
		++$st['more'];
		if ( ! isset( $st['mo'] ) || ! is_array( $st['mo'] ) ) {
			$st['mo'] = array();
		}
		$st['mo'][ $check ] = ( isset( $st['mo'][ $check ] ) ? (int) $st['mo'][ $check ] : 0 ) + 1;
	}

	/**
	 * How much an issue weighs when the list is full: its level as a number (see LEVELS), 0 when it is ignored.
	 *
	 * @param array $issue   The issue.
	 * @param array $ignored The ignored issues.
	 * @return int
	 */
	private static function rank( array $issue, array $ignored ) {
		return self::is_ignored( $issue, $ignored ) ? 0 : self::LEVELS[ $issue['level'] ];
	}

	/**
	 * The weight of the least serious issue in a list (see rank()).
	 *
	 * @param array $found   The issues.
	 * @param array $ignored The ignored issues.
	 * @return int
	 */
	private static function lowest( array $found, array $ignored ) {
		$low = self::LEVELS['critical'];
		foreach ( $found as $one ) {
			$low = min( $low, self::rank( $one, $ignored ) );
		}
		return $low;
	}

	/**
	 * An issue's id: the same issue keeps its id from scan to scan.
	 *
	 * @param string $check The check.
	 * @param string $kind  The kind ('' for most).
	 * @param string $where Where.
	 * @return string
	 */
	public static function issue_id( $check, $kind, $where ) {
		return substr( md5( $check . '|' . $kind . '|' . $where ), 0, 12 );
	}

	/**
	 * Say how a check went (shown beside it: checked, or not checked and why).
	 *
	 * @param array  $st    The state.
	 * @param string $check The check's id.
	 * @param string $state 'checked' or 'not'.
	 * @param string $text  Plain words.
	 */
	public static function note( array &$st, $check, $state, $text ) {
		$st['notes'][ $check ] = array( 'state' => 'not' === $state ? 'not' : 'checked', 'text' => (string) $text );
	}

	/**
	 * The scan is done: keep what it found, and pass new issues at or above the alert level on, once (see tell()).
	 *
	 * @param array $st The state.
	 * @return bool False: the scan is no longer the one this step works on (see ours()), and nothing was kept.
	 */
	private static function finish( array $st ) {
		self::reread();
		self::admins_off();
		$before  = self::issues();
		$was     = isset( $before['list'] ) && is_array( $before['list'] ) ? $before['list'] : array();
		$ignored = self::ignored();
		$list    = array();
		$new     = array();
		foreach ( $st['found'] as $id => $issue ) {
			$issue['first'] = isset( $was[ $id ]['first'] ) && $was[ $id ]['sig'] === $issue['sig'] ? (int) $was[ $id ]['first'] : time();
			$list[ $id ]    = $issue;
			if ( ( ! isset( $was[ $id ] ) || $was[ $id ]['sig'] !== $issue['sig'] ) && ! self::is_ignored( $issue, $ignored ) ) {
				$new[ $id ] = $issue;
			}
		}
		uasort(
			$list,
			static function ( $a, $b ) {
				$by_level = self::LEVELS[ $b['level'] ] <=> self::LEVELS[ $a['level'] ];
				return 0 !== $by_level ? $by_level : strcmp( $a['check'] . $a['where'], $b['check'] . $b['where'] );
			}
		);
		$row = array(
			'at'      => time(),
			'run'     => isset( $st['run'] ) ? (string) $st['run'] : '',
			'tell'    => array_map( 'strval', array_keys( $new ) ),
			'started' => (int) $st['started'],
			'again'   => isset( $st['again'] ) ? (int) $st['again'] : 0,
			'by'      => (string) $st['by'],
			'steps'   => (int) $st['steps'],
			'list'    => $list,
			'more'    => (int) $st['more'],
			'notes'   => $st['notes'],
			'skipped' => (int) $st['skipped'],
			'files'   => (int) $st['files'],
			'hosts'   => isset( $st['hosts']['own'] ) ? $st['hosts']['own'] : ( isset( $before['hosts'] ) ? $before['hosts'] : array() ),
		);
		if ( '' !== self::settings()['alert'] ) {
			self::tell_later(); // Should this request end before its alerts are sent.
		}
		$kept = self::as_ours(
			$st,
			static function () use ( $row, $ignored ) {
				self::fresh( self::ISSUES );
				$now = self::issues();
				if ( self::this_pass( $now, $row['run'], $row['again'] ) ) {
					// A step of this scan wrote its results and ended before it cleared the scan under way: they stay
					// as they are, with the alerts chosen then and a file restored since marked (see tell()). Results
					// it wrote before it started again (see step()) went by the old settings, and are replaced.
					$row = null;
				}
				if ( null !== $row ) {
					$row['tell'] = self::with_untold( $row, $now, $ignored );
					if ( self::old_row( $now, $row['started'] ) ) {
						// Written by this scan under the version before (its results had no run), whose step ended
						// before it cleared the scan under way: the issues this scan found first are the new ones.
						$row['tell'] = array_values( array_unique( array_merge( $row['tell'], self::old_new( $row, $ignored ) ) ) );
					}
					update_option( self::ISSUES, $row, false );
				}
				delete_option( self::FAILED );
				delete_option( self::STATE );
			}
		);
		if ( ! $kept ) {
			return false;
		}
		wp_clear_scheduled_hook( self::STEP );
		// The lock goes before the alerts: a mail that takes long never keeps a new scan from starting.
		self::$step_ignored = null;
		self::unlock();
		self::tell();
		return true;
	}

	/**
	 * The issues the alerts are told of with these results: the new ones, and those of the results before whose
	 * alerts were never sent (their request ended while it sent them, see tell()) that this scan found again as they
	 * were. One still being sent by another request at this moment can come twice.
	 *
	 * @param array $row     The results.
	 * @param array $before  The results before, as they are now.
	 * @param array $ignored The ignored issues.
	 * @return string[] Issue ids.
	 */
	private static function with_untold( array $row, array $before, array $ignored ) {
		$tell = $row['tell'];
		if ( ! empty( $before['tell'] ) && isset( $before['list'] ) && is_array( $before['list'] ) ) {
			self::fresh( self::TOLD );
			$told = self::told();
			$key  = 'i' . self::tell_key( $before );
			if ( empty( $told[ $key ]['done'] ) ) {
				foreach ( (array) $before['tell'] as $id ) {
					if ( isset( $row['list'][ $id ], $before['list'][ $id ] ) && (string) $row['list'][ $id ]['sig'] === (string) $before['list'][ $id ]['sig'] && ! self::is_ignored( $row['list'][ $id ], $ignored ) ) {
						$tell[] = (string) $id;
					}
				}
			}
		}
		return array_values( array_unique( $tell ) );
	}

	/**
	 * Are these results those of this scan since its last start? A scan that starts again (see step()) keeps its run
	 * and counts its starts in 'again'.
	 *
	 * @param array  $row   Results.
	 * @param string $run   The scan's run.
	 * @param int    $again How many times it started again.
	 * @return bool
	 */
	private static function this_pass( array $row, $run, $again ) {
		return '' !== (string) $run && isset( $row['run'] ) && (string) $row['run'] === (string) $run && ( isset( $row['again'] ) ? (int) $row['again'] : 0 ) === (int) $again;
	}

	/**
	 * Were these results written by the scan that started then, under the version before (its results had no run)?
	 *
	 * @param array $row     Results.
	 * @param int   $started When the scan started.
	 * @return bool
	 */
	private static function old_row( array $row, $started ) {
		return ! isset( $row['run'] ) && ! empty( $row['at'] ) && isset( $row['started'] ) && (int) $row['started'] === (int) $started;
	}

	/**
	 * The new issues of results a scan wrote under the version before (see old_row()): those it found first.
	 *
	 * @param array $row     Results.
	 * @param array $ignored The ignored issues.
	 * @return string[] Their ids.
	 */
	private static function old_new( array $row, array $ignored ) {
		$tell = array();
		foreach ( (array) $row['list'] as $id => $issue ) {
			if ( isset( $issue['first'] ) && (int) $issue['first'] >= (int) $row['started'] && ! self::is_ignored( $issue, $ignored ) ) {
				$tell[] = (string) $id;
			}
		}
		return $tell;
	}

	/**
	 * End the scan that could not save its results (three steps in a row ended while it wrote them, see step()):
	 * the results it had stay (those of the scan before, or of an earlier start of its own, see kept()), the Scan
	 * screen and WP-CLI say what happened, and the alerts are told. Results of its last start the steps wrote before
	 * they ended (under the version before too) end the scan as finished, and their alerts are sent.
	 *
	 * @param array $st The state.
	 * @return string 'idle', or 'done' when its results were saved after all.
	 */
	private static function failed_end( array $st ) {
		$run   = isset( $st['run'] ) ? (string) $st['run'] : '';
		$saved = false;
		if ( '' !== self::settings()['alert'] ) {
			self::tell_later(); // Should this request end before its alerts are sent.
		}
		$ended = self::as_ours(
			$st,
			static function () use ( $st, $run, &$saved ) {
				self::fresh( self::ISSUES );
				$row   = self::issues();
				$again = isset( $st['again'] ) ? (int) $st['again'] : 0;
				// The steps ended after the results were written, before the scan under way was cleared (see finish()):
				// the scan ends with them, as a scan that finished. Not with those written before it started again.
				$saved = self::this_pass( $row, $run, $again );
				if ( ! $saved && 0 === $again && self::old_row( $row, $st['started'] ) ) {
					// Written by this scan under the version before (which never started a scan again): the same, and
					// the issues it found that the scan before had not are told (see finish()).
					self::fresh( self::IGNORED );
					$row['run']   = $run;
					$row['again'] = 0;
					$row['tell']  = self::old_new( $row, self::ignored() );
					update_option( self::ISSUES, $row, false );
					$saved = true;
				}
				if ( $saved ) {
					delete_option( self::FAILED );
				} else {
					update_option(
						self::FAILED,
						array(
							'run'     => $run,
							'again'   => $again,
							'started' => (int) $st['started'],
							'at'      => time(),
							'by'      => (string) $st['by'],
						),
						false
					);
				}
				delete_option( self::STATE );
			}
		);
		if ( ! $ended ) {
			return self::left();
		}
		wp_clear_scheduled_hook( self::STEP );
		self::$step_ignored = null;
		self::unlock();
		// The alerts of the results it wrote (the issues they were written with, see finish()), or the mail that it
		// could not save them.
		self::tell();
		return $saved ? 'done' : 'idle';
	}

	/**
	 * Tell the alerts that a scan could not save its results (see failed_end()).
	 *
	 * @param string $kept What the results kept are (see kept()).
	 */
	private static function alert_failed( $kept ) {
		if ( '' === self::settings()['alert'] ) {
			return;
		}
		$says  = array(
			'none'   => __( 'No scan finished before it, so there are no results yet. Should the next scan end the same way, ask your host to raise the memory or time limit of PHP.', 'doctorx-hardening' ),
			'start'  => __( 'The results kept are those of an earlier start of its own, saved before it started again (what it reads was changed in Settings while it ran). Should the next scan end the same way, ask your host to raise the memory or time limit of PHP.', 'doctorx-hardening' ),
			'before' => __( 'The results of the scan before are kept. Should the next scan end the same way, ask your host to raise the memory or time limit of PHP.', 'doctorx-hardening' ),
		);
		$lines = array(
			__( 'Three steps in a row ended while the scan wrote its results (PHP stopped them, on an error or at a time or memory limit of the server, or they ran over two minutes), so the scan ended without them.', 'doctorx-hardening' ),
			$says[ $kept ],
			'',
			__( 'See the Scan screen:', 'doctorx-hardening' ) . ' ' . self::url(),
		);
		/** This action is documented in includes/class-doctorx-hardening-scan.php (see alert()). */
		do_action(
			'doctorx_hardening_security_event',
			'scan_failed',
			/* translators: %s: site name */
			sprintf( __( '[%s] The security scan could not save its results', 'doctorx-hardening' ), wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) ),
			$lines,
			'high'
		);
	}

	/**
	 * The scan that ended without saving its results, until a scan finishes (see failed_end()).
	 *
	 * @return array { run, again, started, at, by }, or an empty array.
	 */
	public static function failed() {
		$v = get_option( self::FAILED, array() );
		return is_array( $v ) && ! empty( $v['at'] ) ? $v : array();
	}

	/**
	 * What the results kept after a scan that could not save its own are (see failed_end()).
	 *
	 * @param array $failed The scan that could not save its results (see failed()).
	 * @param array $row    The results kept (see issues()).
	 * @return string 'none' (no scan finished before it), 'start' (those of an earlier start of its own, saved
	 *                before it started again) or 'before' (those of the scan before).
	 */
	public static function kept( array $failed, array $row ) {
		if ( empty( $row['at'] ) ) {
			return 'none';
		}
		if ( isset( $failed['run'], $row['run'] ) && '' !== (string) $failed['run'] && (string) $row['run'] === (string) $failed['run'] ) {
			return 'start';
		}
		// Written by it under the version before, which it started again after (see failed_end()).
		return isset( $failed['started'] ) && self::old_row( $row, $failed['started'] ) ? 'start' : 'before';
	}

	/**
	 * New issues at or above the alert level go to the plugin's alerts, in one event for the whole scan.
	 *
	 * @param array $new New issues.
	 */
	private static function alert( array $new ) {
		$min = self::settings()['alert'];
		if ( '' === $min ) {
			return;
		}
		$top   = '';
		$lines = array();
		foreach ( $new as $issue ) {
			if ( self::LEVELS[ $issue['level'] ] < self::LEVELS[ $min ] ) {
				continue;
			}
			if ( '' === $top || self::LEVELS[ $issue['level'] ] > self::LEVELS[ $top ] ) {
				$top = $issue['level'];
			}
			$lines[] = self::level_label( $issue['level'] ) . ': ' . $issue['what'] . ( '' !== $issue['where'] ? ' (' . $issue['where'] . ')' : '' );
		}
		if ( ! $lines ) {
			return;
		}
		$subject = sprintf(
			/* translators: 1: site name, 2: number of issues */
			_n( '[%1$s] The security scan found %2$d new issue', '[%1$s] The security scan found %2$d new issues', count( $lines ), 'doctorx-hardening' ),
			wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ),
			count( $lines )
		);
		$lines[] = '';
		$lines[] = __( 'See every issue and how to fix it:', 'doctorx-hardening' ) . ' ' . self::url();
		/**
		 * A security event for the plugin's alerts to send (the scan sends no mail itself).
		 *
		 * @param string   $kind    'scan_issues'.
		 * @param string   $subject One line.
		 * @param string[] $lines   The issues, one per line, then a link to the Scan screen.
		 * @param string   $level   The highest level among them: low, medium, high or critical.
		 */
		do_action( 'doctorx_hardening_security_event', 'scan_issues', $subject, $lines, $top );
	}

	/**
	 * Send the alerts that are due, each once: those of the saved results (the issues they were written with, see
	 * finish()), and the mail of a scan that could not save its results. Each is marked as being sent before it goes,
	 * and as sent after. One whose request ended while it was sent (PHP stopped it at a time limit while a mail server
	 * was slow to answer), or is still sending it, goes again from WP-Cron five minutes after it began, up to three
	 * tries in all, and the next scan's alerts carry the issues it finds again as they were (see with_untold()). The
	 * mail of a scan that could not save its results is not sent once a scan after it finished: the Scan screen then
	 * shows that scan's results, not the failed one. Should a request end just after its mail went out, that mail can
	 * come again.
	 */
	public static function tell() {
		if ( ! self::gate( self::GATE_WAIT ) ) {
			if ( '' !== self::settings()['alert'] ) {
				self::tell_later(); // Only a request that died in it holds the gate this long.
			}
			return;
		}
		self::fresh( self::ISSUES );
		self::fresh( self::FAILED );
		self::fresh( self::TOLD );
		$row  = self::issues();
		$fail = self::failed();
		$told = self::told();
		$keys = array();
		if ( ! empty( $row['tell'] ) ) {
			$keys['issues'] = 'i' . self::tell_key( $row );
		}
		if ( $fail ) {
			$keys['failed'] = 'f' . self::tell_key( $fail );
		}
		$now  = array(); // Only the alerts of the results and of the failed scan of now stay in the list.
		$due  = array();
		$wait = false;
		$next = 0; // When the first of them is taken for one whose request ended.
		foreach ( $keys as $what => $key ) {
			$one = isset( $told[ $key ] ) ? $told[ $key ] : array(
				'at'    => 0,
				'done'  => false,
				'tries' => 0,
			);
			// One whose request ended each time it was sent, three times (a mail server that answers past PHP's time
			// limit every time), is not tried again: the next scan's alerts carry the issues it finds again.
			if ( ! $one['done'] && $one['tries'] < self::DEAD_TRIES ) {
				// One on its way since a time later than now (the server's clock was set back) is counted from now, so
				// it and the others are still looked at again within five minutes.
				$one['at'] = min( $one['at'], time() );
				// One sent for over five minutes is taken for one whose request ended: it goes again.
				if ( $one['at'] > time() - self::WAIT ) {
					$wait = true; // Another request is sending it now.
				} else {
					$one          = array(
						'at'    => time(),
						'done'  => false,
						'tries' => $one['tries'] + 1,
					);
					$due[ $what ] = $key;
				}
				$next = $next ? min( $next, $one['at'] + self::WAIT ) : $one['at'] + self::WAIT;
			}
			$now[ $key ] = $one;
		}
		if ( ( $due || $wait ) && '' !== self::settings()['alert'] ) {
			// Should this request end while it sends them, or the other one, WP-Cron looks again once the first of them
			// has been on its way five minutes. Asked for before the claims are written, so a request that ends at any
			// point after them leaves it behind. Not while no scan mails are sent: alert() and alert_failed() send
			// nothing then.
			self::tell_later( $next );
		}
		if ( $now !== $told ) {
			update_option( self::TOLD, $now, false );
		}
		self::ungate();
		foreach ( $due as $what => $key ) {
			if ( 'issues' === $what ) {
				self::fresh( self::IGNORED );
				$ignored = self::ignored();
				$new     = array();
				foreach ( (array) $row['tell'] as $id ) {
					if ( isset( $row['list'][ $id ] ) && ! self::is_ignored( $row['list'][ $id ], $ignored ) ) {
						$new[ $id ] = $row['list'][ $id ];
					}
				}
				self::alert( $new );
			} else {
				self::alert_failed( self::kept( $fail, $row ) );
			}
			$gate = self::gate( self::GATE_WAIT ); // Not had: marked all the same (at worst a mail comes twice).
			self::fresh( self::TOLD );
			$told = self::told();
			if ( isset( $told[ $key ] ) ) {
				$told[ $key ]['done'] = true;
				update_option( self::TOLD, $told, false );
			}
			if ( $gate ) {
				self::ungate();
			}
		}
	}

	/**
	 * The alerts that are due go from WP-Cron (see tell()).
	 *
	 * @param int $at When: by default in five minutes. A WP-Cron run that comes a moment before an alert on its way is
	 *                taken for one whose request ended (finish() asks for it before the alerts are claimed) asks for
	 *                that moment, not for five minutes later.
	 */
	private static function tell_later( $at = 0 ) {
		if ( ! wp_next_scheduled( self::TELL ) ) {
			wp_schedule_single_event( $at > time() ? (int) $at : time() + self::WAIT, self::TELL );
		}
	}

	/** @return array The alerts sent or being sent (see tell()): key => { at, done, tries }. */
	private static function told() {
		$v   = get_option( self::TOLD, array() );
		$out = array();
		foreach ( is_array( $v ) ? $v : array() as $k => $one ) {
			if ( is_array( $one ) ) {
				$out[ (string) $k ] = array(
					'at'    => isset( $one['at'] ) ? (int) $one['at'] : 0,
					'done'  => ! empty( $one['done'] ),
					'tries' => isset( $one['tries'] ) ? (int) $one['tries'] : 0,
				);
			}
		}
		return $out;
	}

	/**
	 * @param array $r Results, or the scan that could not save them.
	 * @return string The scan they are of, and how many times it started again (see this_pass()).
	 */
	private static function tell_key( array $r ) {
		if ( empty( $r['run'] ) ) {
			return 's' . ( isset( $r['started'] ) ? (int) $r['started'] : 0 );
		}
		return (string) $r['run'] . ( empty( $r['again'] ) ? '' : '.' . (int) $r['again'] );
	}

	/** @return string The Scan screen. */
	public static function url( $args = array() ) {
		return add_query_arg( array_merge( array( 'page' => DoctorX_Hardening_Admin::SLUG, 'tab' => self::TAB ), $args ), admin_url( 'options-general.php' ) );
	}

	/**
	 * A level in words.
	 *
	 * @param string $level low, medium, high or critical.
	 * @return string
	 */
	public static function level_label( $level ) {
		$l = array(
			'critical' => __( 'Critical', 'doctorx-hardening' ),
			'high'     => __( 'High', 'doctorx-hardening' ),
			'medium'   => __( 'Medium', 'doctorx-hardening' ),
			'low'      => __( 'Low', 'doctorx-hardening' ),
		);
		return isset( $l[ $level ] ) ? $l[ $level ] : (string) $level;
	}

	/* ------------------------------------------------------------------ issues and ignoring */

	/** @return array What the last finished scan found (empty before the first). */
	public static function issues() {
		$v = get_option( self::ISSUES, array() );
		return is_array( $v ) ? $v : array();
	}

	/** @return array Ignored issues: id => { how: always|changed, sig, at, what, where }. */
	public static function ignored() {
		$v = get_option( self::IGNORED, array() );
		return is_array( $v ) ? $v : array();
	}

	/**
	 * Is an issue ignored now?
	 *
	 * @param array      $issue   The issue.
	 * @param array|null $ignored The list (read when not given).
	 * @return bool
	 */
	public static function is_ignored( array $issue, $ignored = null ) {
		$ignored = null === $ignored ? self::ignored() : $ignored;
		if ( ! isset( $ignored[ $issue['id'] ] ) ) {
			return false;
		}
		$i = $ignored[ $issue['id'] ];
		return 'always' === $i['how'] || (string) $i['sig'] === (string) $issue['sig'];
	}

	/**
	 * The last scan's issues, open first, then ignored.
	 *
	 * @return array { open: array, ignored: array }
	 */
	public static function split() {
		$row     = self::issues();
		$ignored = self::ignored();
		$out     = array( 'open' => array(), 'ignored' => array() );
		foreach ( isset( $row['list'] ) ? (array) $row['list'] : array() as $id => $issue ) {
			$out[ self::is_ignored( $issue, $ignored ) ? 'ignored' : 'open' ][ $id ] = $issue;
		}
		return $out;
	}

	/**
	 * Ignore an issue of the last scan.
	 *
	 * @param string $id  The issue's id.
	 * @param string $how 'always', or 'changed' (until it changes).
	 * @return bool|null The issue was found, and is ignored; null: not saved, as another request held the list (see
	 *                   change_ignored()).
	 */
	public static function ignore( $id, $how ) {
		$row = self::issues();
		$id  = (string) $id;
		if ( ! isset( $row['list'][ $id ] ) ) {
			return false;
		}
		$issue = $row['list'][ $id ];
		$entry = array(
			'how'   => 'always' === $how ? 'always' : 'changed',
			'sig'   => (string) $issue['sig'],
			'at'    => time(),
			'what'  => (string) $issue['what'],
			'where' => (string) $issue['where'],
			'check' => (string) $issue['check'],
		);
		return self::change_ignored(
			static function ( array $ignored ) use ( $id, $entry ) {
				$ignored[ $id ] = $entry;
				return $ignored;
			}
		);
	}

	/**
	 * Show an ignored issue again.
	 *
	 * @param string $id The issue's id.
	 * @return bool|null It was ignored, and is shown again; null: not saved, as another request held the list (see
	 *                   change_ignored()).
	 */
	public static function unignore( $id ) {
		$id = (string) $id;
		return self::change_ignored(
			static function ( array $ignored ) use ( $id ) {
				if ( ! isset( $ignored[ $id ] ) ) {
					return null;
				}
				unset( $ignored[ $id ] );
				return $ignored;
			}
		);
	}

	/**
	 * Change the ignored issues as they are now, inside the gate (see gate()): two changes made in the same moment,
	 * from two screens or from the screen and WP-CLI, are both kept.
	 *
	 * @param callable $change Takes the list and gives it back changed, or null to leave it as it is.
	 * @return bool|null The list was changed; null: nothing was written, as the gate was not had in five seconds.
	 */
	private static function change_ignored( $change ) {
		if ( ! self::gate( self::GATE_WAIT ) ) {
			// Only a request that died in it holds the gate this long (it goes after two minutes). A list written
			// without it could undo a change made in the same moment, so nothing is written: the screen and WP-CLI say
			// to try again.
			return null;
		}
		self::fresh( self::IGNORED );
		$new = call_user_func( $change, self::ignored() );
		if ( is_array( $new ) ) {
			update_option( self::IGNORED, $new, false );
		}
		self::ungate();
		return is_array( $new );
	}

	/* ------------------------------------------------------------------ repair */

	/** @return string The folder where copies of restored files are kept (in uploads, closed to the web). */
	public static function dir() {
		$up = wp_upload_dir( null, false );
		return trailingslashit( $up['basedir'] ) . 'doctorx-hardening-scan';
	}

	/** @return WP_Filesystem_Direct WordPress's own direct file access. */
	public static function fs() {
		if ( ! class_exists( 'WP_Filesystem_Direct', false ) ) {
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-base.php';
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';
		}
		return new WP_Filesystem_Direct( null );
	}

	/**
	 * Restore a WordPress file the scan found changed or missing: the official copy is fetched from WordPress.org
	 * (core.svn.wordpress.org), checked against the published checksum, and written in place. The file as it was is
	 * kept first in uploads/doctorx-hardening-scan (closed to the web).
	 *
	 * @param string $id The issue's id.
	 * @return string|WP_Error What was done.
	 */
	public static function restore( $id ) {
		$row = self::issues();
		$id  = (string) $id;
		if ( ! isset( $row['list'][ $id ] ) || 'core' !== $row['list'][ $id ]['repair'] ) {
			return new WP_Error( 'drxh_scan_no_repair', __( 'That issue has no repair button. Run the scan again.', 'doctorx-hardening' ) );
		}
		$file = (string) $row['list'][ $id ]['where'];
		$sums = DoctorX_Hardening_Core_Sums::get( DoctorX_Hardening_Core_Sums::locales()[0] );
		if ( ! isset( $sums[ $file ] ) || 0 === strpos( $file, 'wp-content' ) || false !== strpos( $file, '..' ) ) {
			return new WP_Error( 'drxh_scan_not_core', __( 'WordPress.org does not list that file for this version, so it was not restored.', 'doctorx-hardening' ) );
		}
		$res = wp_remote_get( 'https://core.svn.wordpress.org/tags/' . rawurlencode( DoctorX_Hardening_Core_Sums::version() ) . '/' . str_replace( '%2F', '/', rawurlencode( $file ) ), array( 'timeout' => 20 ) );
		$body = is_wp_error( $res ) ? '' : (string) wp_remote_retrieve_body( $res );
		if ( is_wp_error( $res ) || 200 !== (int) wp_remote_retrieve_response_code( $res ) || md5( $body ) !== $sums[ $file ] ) {
			return new WP_Error( 'drxh_scan_fetch', __( 'The official copy could not be fetched from WordPress.org, or it did not match its checksum. Nothing was changed.', 'doctorx-hardening' ) );
		}
		$fs   = self::fs();
		$path = DoctorX_Hardening_Core_Sums::root() . $file;
		$kept = '';
		if ( file_exists( $path ) ) {
			$dir = self::dir();
			if ( ! wp_mkdir_p( $dir ) ) {
				return new WP_Error( 'drxh_scan_dir', __( 'The folder for the copy could not be made in uploads, so nothing was changed.', 'doctorx-hardening' ) );
			}
			self::close_dir( $dir );
			$kept = $dir . '/' . str_replace( '/', '__', $file ) . '.' . gmdate( 'Ymd-His' ) . '.bak';
			if ( ! $fs->copy( $path, $kept, true, 0600 ) ) {
				return new WP_Error( 'drxh_scan_copy', __( 'A copy of the file could not be kept, so nothing was changed.', 'doctorx-hardening' ) );
			}
		}
		// WordPress's file mode (WP_Filesystem() defines it; a WP-CLI or early request may not have run that).
		$mode = defined( 'FS_CHMOD_FILE' ) ? FS_CHMOD_FILE : ( ( fileperms( ABSPATH . 'index.php' ) & 0777 ) | 0644 );
		if ( ! $fs->put_contents( $path, $body, $mode ) ) {
			return new WP_Error( 'drxh_scan_write', __( 'The file could not be written. Check the folder\'s permissions.', 'doctorx-hardening' ) );
		}
		// A scan may have finished while the copy was fetched: the issue is marked in the results as they are now, and
		// only while it is still the same issue, inside the gate, so results a step writes in the same moment are never
		// written over by the older ones read above (see as_ours()).
		// Not had in five seconds (only a request that died in it holds it that long): the issue is not marked, as
		// results written without the gate could be older than a step's. The next scan finds the file as published.
		$issue = $row['list'][ $id ];
		if ( self::gate( self::GATE_WAIT ) ) {
			self::fresh( self::ISSUES );
			$now = self::issues();
			if ( isset( $now['list'][ $id ] ) && (string) $now['list'][ $id ]['where'] === (string) $issue['where'] && (string) $now['list'][ $id ]['sig'] === (string) $issue['sig'] ) {
				$now['list'][ $id ]['fixed'] = time();
				update_option( self::ISSUES, $now, false );
			}
			self::ungate();
		}
		return '' !== $kept
			/* translators: 1: file, 2: where the old copy is kept */
			? sprintf( __( '%1$s was restored from WordPress.org. The file as it was is kept in %2$s.', 'doctorx-hardening' ), $file, str_replace( ABSPATH, '', $kept ) )
			/* translators: %s: file */
			: sprintf( __( '%s was restored from WordPress.org.', 'doctorx-hardening' ), $file );
	}

	/**
	 * A folder in uploads that the web server does not serve (Apache), with an empty index.
	 *
	 * @param string $dir The folder.
	 */
	private static function close_dir( $dir ) {
		if ( file_exists( $dir . '/index.php' ) && file_exists( $dir . '/.htaccess' ) ) {
			return;
		}
		$fs = self::fs();
		$fs->put_contents( $dir . '/.htaccess', "Require all denied\nDeny from all\n", 0644 );
		$fs->put_contents( $dir . '/index.php', "<?php\n// Silence.\n", 0644 );
	}

	/** Copies of restored files go (uninstall). */
	public static function delete_copies() {
		$dir = self::dir();
		if ( is_dir( $dir ) ) {
			self::fs()->rmdir( $dir, true );
		}
	}

	/* ------------------------------------------------------------------ administrators */

	/**
	 * A role was given through WordPress: an administrator made this way is known.
	 *
	 * @param int    $user_id The user.
	 * @param string $role    The role.
	 */
	public static function role_given( $user_id, $role ) {
		if ( 'administrator' === $role && self::here() ) {
			self::know_admin( (int) $user_id );
		}
	}

	/**
	 * A super admin was named through WordPress.
	 *
	 * @param int $user_id The user.
	 */
	public static function super_given( $user_id ) {
		self::know_admin( (int) $user_id );
	}

	/**
	 * Remember that an administrator was made through WordPress.
	 *
	 * @param int $user_id The user.
	 */
	public static function know_admin( $user_id ) {
		$v = get_option( self::ADMINS, array() );
		if ( ! is_array( $v ) || ! isset( $v['ids'] ) ) {
			return;
		}
		if ( ! in_array( (int) $user_id, $v['ids'], true ) ) {
			$v['ids'][] = (int) $user_id;
			update_option( self::ADMINS, $v, true );
		}
	}

	/**
	 * An administrator signed in: remember when (for "never signed in").
	 *
	 * @param string  $login The name.
	 * @param WP_User $user  The user.
	 */
	public static function signed_in( $login, $user ) {
		if ( $user instanceof WP_User && ( in_array( 'administrator', (array) $user->roles, true ) || is_super_admin( $user->ID ) ) ) {
			update_user_meta( $user->ID, self::SIGNED, time() );
		}
	}

	/* ------------------------------------------------------------------ how the visitor's address reads */

	/**
	 * Remember how this request's address reads (the Scan screen, opened by an administrator): the scan itself runs
	 * by cron, where there is no visitor to look at.
	 */
	public static function snapshot() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$heads = array();
		foreach ( array( 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP', 'HTTP_TRUE_CLIENT_IP', 'HTTP_FORWARDED' ) as $h ) {
			if ( isset( $_SERVER[ $h ] ) && is_string( $_SERVER[ $h ] ) && '' !== trim( sanitize_text_field( wp_unslash( $_SERVER[ $h ] ) ) ) ) {
				$heads[] = $h;
			}
		}
		$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? DoctorX_Hardening_Guard::plain( sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) ) : ''; // Checked as one address.
		$seen   = array(
			'at'      => time(),
			'remote'  => $remote,
			'ip'      => DoctorX_Hardening_Guard::ip(),
			'heads'   => $heads,
			'edge'    => '' !== $remote && DoctorX_Hardening_Guard::is_edge( $remote ) ? 1 : 0,
			'unnamed' => DoctorX_Hardening_Probe_Ban::remember_unnamed(),
		);
		$was = get_option( self::SEEN, array() );
		if ( ! is_array( $was ) || array_diff_key( $was, array( 'at' => 1 ) ) !== array_diff_key( $seen, array( 'at' => 1 ) ) || (int) $was['at'] < time() - HOUR_IN_SECONDS ) {
			update_option( self::SEEN, $seen, false );
		}
	}

	/* ------------------------------------------------------------------ the lock */

	/**
	 * Read an option fresh (another request may have written it).
	 *
	 * @param string $option Name.
	 */
	private static function fresh( $option ) {
		wp_cache_delete( $option, 'options' );
		$no = wp_cache_get( 'notoptions', 'options' );
		if ( is_array( $no ) && isset( $no[ $option ] ) ) {
			unset( $no[ $option ] );
			wp_cache_set( 'notoptions', $no, 'options' );
		}
	}

	/** @return bool The lock is held (another step that died more than two minutes ago is taken over). */
	private static function lock() {
		if ( ! self::gate() ) {
			return false; // Another request is taking or letting go of the lock: as busy as a lock held.
		}
		self::fresh( self::LOCK );
		$at = get_option( self::LOCK, false );
		if ( false !== $at && (int) $at >= time() - self::LOCK_AGE ) {
			self::ungate();
			return false;
		}
		$mine = time() . ' ' . self::rand_id();
		update_option( self::LOCK, $mine, false );
		self::$held = $mine;
		// A lock left by a step that ended without letting it go (it died, or ran past the lock's two minutes):
		// this step takes its place, and the scan counts that end (see step()).
		self::$took = false !== $at;
		self::ungate();
		return true;
	}

	/**
	 * Let the lock go, unless another step took it over (this one ran past the lock's two minutes): that one has it.
	 *
	 * @return bool The lock was this request's to let go.
	 */
	private static function unlock() {
		if ( '' === self::$held ) {
			return false; // Let go already (see finish()).
		}
		$gate       = self::gate(); // Not had in half a second (a request that died in it): let go as before the gate.
		$mine       = self::mine();
		self::$held = '';
		if ( $mine ) {
			delete_option( self::LOCK );
			self::fresh( self::LOCK );
		}
		// The take-over mark of versions before 0.20.3, should one have been left.
		delete_option( self::LOCK . '_take' );
		if ( $gate ) {
			self::ungate();
		}
		return $mine;
	}

	/**
	 * The gate: taking the lock, letting it go and the saves of a step (see as_ours()) happen one request at a time.
	 * add_option() looks for the row first and writes it after, so two requests can both find the lock free and both
	 * take it; WordPress's upgrader lock adds its row in one INSERT IGNORE, which only one request can do. The gate is
	 * held for a few reads and writes. One left by a request that died in it goes after the lock's two minutes.
	 *
	 * @param float $wait Seconds to try for: half a second to take or let go of the lock (a step that does not get it
	 *                    is busy, and comes again), GATE_WAIT for a write of the results, of the ignored issues or of
	 *                    the alerts sent.
	 * @return bool The gate is held.
	 */
	private static function gate( $wait = 0.5 ) {
		if ( ! class_exists( 'WP_Upgrader', false ) ) {
			require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
		}
		$until = microtime( true ) + (float) $wait;
		while ( true ) {
			self::fresh( self::GATE . '.lock' );
			if ( WP_Upgrader::create_lock( self::GATE, self::LOCK_AGE ) ) {
				return true;
			}
			if ( microtime( true ) >= $until ) {
				return false;
			}
			usleep( 20000 );
		}
	}

	/** Open the gate again. */
	private static function ungate() {
		WP_Upgrader::release_lock( self::GATE );
		self::fresh( self::GATE . '.lock' );
	}

	/** @return bool The lock is still the one this request took (or it took none). */
	private static function mine() {
		if ( '' === self::$held ) {
			return true;
		}
		self::fresh( self::LOCK );
		return (string) get_option( self::LOCK, '' ) === self::$held;
	}

	/**
	 * No list of administrators is kept while that check is off: a step that began before it was turned off may have
	 * made it again (see save()).
	 */
	private static function admins_off() {
		if ( ! in_array( 'admins', (array) self::settings()['ticks'], true ) && false !== get_option( self::ADMINS ) ) {
			delete_option( self::ADMINS );
		}
	}

	/* ------------------------------------------------------------------ moving over from Wordfence */

	/**
	 * Take over Wordfence's scan settings: which checks were ticked, the schedule, the alert level, the paths left
	 * out, whether files outside WordPress's own folders were scanned, and the issues ignored there (where they match
	 * an issue this scan finds). The checks are those its scan type really runs (wfScanner), else the ticked boxes.
	 * Reads Wordfence through its own wfConfig, wfScanner and wfIssues classes, so Wordfence must be active. Nothing
	 * secret is read.
	 *
	 * @param bool $dry_run Only say what would change.
	 * @return string[] Plain lines: what was (or would be) taken over, and what was not.
	 */
	public static function import_wordfence( $dry_run = true ) {
		$lines = array();
		if ( ! class_exists( 'wfConfig', false ) || ! is_callable( array( 'wfConfig', 'get' ) ) ) {
			return array( __( 'Scan: Wordfence was not found (it must be active for the import). Nothing changed.', 'doctorx-hardening' ) );
		}
		$get = static function ( $key, $def = null ) {
			return call_user_func( array( 'wfConfig', 'get' ), $key, $def );
		};
		// The checks Wordfence really runs: its Quick, Limited, Standard and High Sensitivity scan types use fixed
		// sets, and only Custom reads the boxes ticked on its settings screen. Every set names every check it can
		// run, so a setting in none of them is one Wordfence no longer runs: off (the old scansEnabled_options box
		// must not tick "Suspicious settings" when suspiciousOptions is off). The two old wpscan checks are the
		// exception: Wordfence 9.2.1 no longer runs them, but ours are cheap and safe, so their boxes still count.
		$eff = null;
		if ( class_exists( 'wfScanner', false ) && is_callable( array( 'wfScanner', 'shared' ) ) ) {
			$scanner = call_user_func( array( 'wfScanner', 'shared' ) );
			if ( is_object( $scanner ) && is_callable( array( $scanner, 'scanOptions' ) ) ) {
				$eff = $scanner->scanOptions();
			}
		}
		$box_only = array( 'scansEnabled_wpscan_fullPathDisclosure', 'scansEnabled_wpscan_directoryListingEnabled' );
		$opt      = static function ( $key ) use ( $eff, $get, $box_only ) {
			if ( ! is_array( $eff ) || in_array( $key, $box_only, true ) ) {
				return $get( $key, false );
			}
			return array_key_exists( $key, $eff ) ? $eff[ $key ] : false;
		};
		$map    = array(
			'wafStatus'                      => 'firewall',
			'diskSpace'                      => 'disk',
			'checkHowGetIPs'                 => 'address',
			'suspiciousOptions'              => 'options',
			'options'                        => 'options',
			'suspiciousAdminUsers'           => 'admins',
			'oldVersions'                    => 'versions',
			'passwds'                        => 'passwords',
			'core'                           => 'core',
			'coreUnknown'                    => 'core_unknown',
			'plugins'                        => 'plugins',
			'themes'                         => 'themes',
			'malware'                        => 'malware',
			'fileContents'                   => 'malware',
			'posts'                          => 'posts',
			'comments'                       => 'comments',
			'checkGSB'                       => 'gsb',
			'fileContentsGSB'                => 'gsb',
			'wpscan_fullPathDisclosure'      => 'fpd',
			'wpscan_directoryListingEnabled' => 'listing',
			'checkReadableConfig'            => 'public',
			'suspectedFiles'                 => 'public',
		);
		$labels = DoctorX_Hardening_Scan_Checks::labels();
		$ticks  = array();
		foreach ( $map as $wf => $ours ) {
			if ( $opt( 'scansEnabled_' . $wf ) ) {
				$ticks[ $ours ] = 1;
			}
		}
		$ticks = array_values( array_intersect( array_keys( $labels ), array_keys( $ticks ) ) );
		$new   = array( 'ticks' => $ticks );
		/* translators: %s: names of checks */
		$lines[] = sprintf( __( 'Scan: checks ticked: %s.', 'doctorx-hardening' ), $ticks ? implode( ', ', array_intersect_key( $labels, array_flip( $ticks ) ) ) : __( 'none', 'doctorx-hardening' ) );
		$left = array();
		foreach ( array( 'geoipSupport', 'highSense', 'scanImages' ) as $wf ) {
			if ( $opt( 'scansEnabled_' . $wf ) ) {
				$left[] = $wf;
			}
		}
		if ( $left ) {
			/* translators: %s: Wordfence setting names */
			$lines[] = sprintf( __( 'Scan: not taken over (this scan has no such check): %s.', 'doctorx-hardening' ), implode( ', ', $left ) );
		}
		$new['outside'] = $opt( 'other_scanOutside' ) ? 1 : 0;
		$lines[]        = $new['outside']
			? __( 'Scan: files outside WordPress\'s own folders are scanned too (Wordfence scanned them).', 'doctorx-hardening' )
			: __( 'Scan: files outside WordPress\'s own folders are not scanned (Wordfence did not scan them either).', 'doctorx-hardening' );
		if ( in_array( 'gsb', $ticks, true ) && '' === DoctorX_Hardening_Activity_Vault::get( 'scan_gsb' ) ) {
			$lines[] = __( 'Scan: Google Safe Browsing is ticked, but it runs only once your own key is saved on the Scan screen (Wordfence used its own service).', 'doctorx-hardening' );
		}
		$new['on'] = $get( 'scheduledScansEnabled', false ) ? 1 : 0;
		$hour      = (int) $get( 'schedStartHour', -1 );
		if ( $hour >= 0 && $hour <= 23 ) {
			$new['hour'] = $hour;
		}
		$lines[] = $new['on']
			/* translators: %d: hour of the day */
			? sprintf( __( 'Scan: the daily scan is on, at %d:07.', 'doctorx-hardening' ), isset( $new['hour'] ) ? $new['hour'] : self::settings()['hour'] )
			: __( 'Scan: the daily scan stays off (it was off in Wordfence).', 'doctorx-hardening' );
		if ( $new['on'] && ! isset( $new['hour'] ) ) {
			$lines[] = __( 'Scan: Wordfence picked its own hour, so the hour set here is kept.', 'doctorx-hardening' );
		}
		$new['alert'] = '';
		if ( $get( 'alertOn_scanIssues', false ) ) {
			$sev          = (int) $get( 'alertOn_severityLevel', 25 );
			$new['alert'] = $sev >= 100 ? 'critical' : ( $sev >= 75 ? 'high' : 'medium' );
		}
		$lines[] = '' === $new['alert']
			? __( 'Scan: no alert for issues (it was off in Wordfence).', 'doctorx-hardening' )
			/* translators: %s: a level */
			: sprintf( __( 'Scan: issues at level %s and higher go to the alerts.', 'doctorx-hardening' ), self::level_label( $new['alert'] ) );
		$exclude = trim( str_replace( "\r", '', (string) $get( 'scan_exclude', '' ) ) );
		if ( '' !== $exclude ) {
			$new['leave_out'] = $exclude;
			/* translators: %d: number of lines */
			$lines[] = sprintf( _n( 'Scan: %d path left out of the scan.', 'Scan: %d paths left out of the scan.', count( explode( "\n", $exclude ) ), 'doctorx-hardening' ), count( explode( "\n", $exclude ) ) );
		}
		$take = self::wordfence_ignored();
		$said = count( $lines );
		/* translators: 1: number taken over, 2: number not */
		$lines[] = sprintf( __( 'Scan: ignored issues taken over: %1$d. Not taken over (no matching check here, the item is gone, or its file took too long to read): %2$d.', 'doctorx-hardening' ), count( $take['list'] ), (int) $take['not'] );
		if ( ! $dry_run ) {
			self::save( $new );
		}
		if ( ! $dry_run && $take['list'] ) {
			// Merged into the list as it is now, after the slow reads above: an issue ignored in the meantime stays.
			$merged = self::change_ignored(
				static function ( array $ignored ) use ( $take ) {
					foreach ( $take['list'] as $id => $one ) {
						if ( ! isset( $ignored[ $id ] ) ) {
							$ignored[ $id ] = $one;
						}
					}
					return $ignored;
				}
			);
			if ( null === $merged ) {
				$lines[ $said ] = __( 'Scan: the ignored issues were not taken over, as another request was changing that list. Run the import again in two minutes.', 'doctorx-hardening' );
			}
		}
		return $lines;
	}

	/**
	 * Wordfence's ignored issues, as this scan's.
	 *
	 * @return array { list: id => ignored entry, not: count left out }
	 */
	private static function wordfence_ignored() {
		$out = array(
			'list' => array(),
			'not'  => 0,
		);
		if ( ! class_exists( 'wfIssues', false ) || ! is_callable( array( 'wfIssues', 'shared' ) ) ) {
			return $out;
		}
		$wf  = call_user_func( array( 'wfIssues', 'shared' ) );
		$got = is_object( $wf ) && is_callable( array( $wf, 'getIssues' ) ) ? $wf->getIssues( 0, 0, 0, 1000 ) : array();
		$all = isset( $got['ignored'] ) && is_array( $got['ignored'] ) ? $got['ignored'] : array();
		$root  = wp_normalize_path( DoctorX_Hardening_Core_Sums::root() );
		$until = microtime( true ) + 15; // A file that never ends takes a while to hash: past this, files are left out.
		foreach ( $all as $i ) {
			$type  = isset( $i['type'] ) ? (string) $i['type'] : '';
			$data  = isset( $i['data'] ) && is_array( $i['data'] ) ? $i['data'] : array();
			$how   = isset( $i['status'] ) && 'ignoreP' === $i['status'] ? 'always' : 'changed';
			$check = '';
			$kind  = '';
			$where = '';
			$sig   = '';
			if ( ( 'knownfile' === $type || 'file' === $type ) && isset( $data['file'] ) ) {
				$where = ltrim( wp_normalize_path( (string) $data['file'] ), '/' );
				$types = array(
					'core'    => 'core',
					'unknown' => 'core_unknown',
					'plugin'  => 'plugins',
					'theme'   => 'themes',
				);
				$ctype = isset( $data['cType'] ) ? (string) $data['cType'] : '';
				if ( 'file' === $type ) {
					$check = 'malware';
					$kind  = 'sig';
				} elseif ( isset( $types[ $ctype ] ) ) {
					$check = $types[ $ctype ];
				}
				$path = $root . $where;
				$sig  = '';
				if ( microtime( true ) < $until ) {
					$sig = is_file( $path ) ? (string) DoctorX_Hardening_Core_Sums::file_hash( $path ) : ( 'core' === $check ? 'missing' : '' );
				}
			} elseif ( 'suspiciousAdminUsers' === $type && isset( $data['userID'] ) ) {
				$u     = get_userdata( (int) $data['userID'] );
				$check = $u ? 'admins' : '';
				$kind  = 'outside';
				$where = $u ? $u->user_login . ' (#' . $u->ID . ')' : '';
				$sig   = 'outside';
			} elseif ( 'easyPassword' === $type && isset( $data['ID'] ) ) {
				$u     = get_userdata( (int) $data['ID'] );
				$check = $u ? 'passwords' : '';
				$where = $u ? $u->user_login . ' (#' . $u->ID . ')' : '';
				$sig   = $u ? md5( $u->user_pass ) : '';
			}
			if ( '' === $check || '' === $where || '' === $sig ) {
				++$out['not'];
				continue;
			}
			$out['list'][ self::issue_id( $check, $kind, $where ) ] = array(
				'how'   => $how,
				'sig'   => $sig,
				'at'    => time(),
				'what'  => isset( $i['shortMsg'] ) ? sanitize_text_field( (string) $i['shortMsg'] ) : '',
				'where' => $where,
				'check' => $check,
			);
		}
		return $out;
	}

	/* ------------------------------------------------------------------ switched off, deleted */

	/** The plugin is switched off: no scan runs while it is. */
	public static function deactivated() {
		wp_unschedule_hook( self::HOOK ); // The daily start, and one put off while a stopped scan's step ended.
		wp_clear_scheduled_hook( self::STEP );
		wp_clear_scheduled_hook( self::TELL );
	}

	/** Every option of the scan (uninstall, a site deleted). */
	public static function options() {
		return array( self::OPTION, self::STATE, self::ISSUES, self::IGNORED, self::ADMINS, self::SEEN, self::LOCK, self::LOCK . '_take', self::GATE . '.lock', self::STOPPED, self::FAILED, self::TOLD );
	}
}
