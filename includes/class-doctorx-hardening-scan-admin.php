<?php
/**
 * Settings → Hardening → Scan: the scan's switches, "Scan now", what the last scan found, and ignoring or repairing.
 *
 * Only for those who manage the site. Every button is a form with its own nonce, sent to admin-post.php.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Scan_Admin {

	/** The buttons. */
	const ACTIONS = array( 'save', 'now', 'stop', 'ignore', 'unignore', 'restore' );

	/** @var string The button whose nonce guard() checked. */
	private static $doing = '';

	public static function admin_init() {
		foreach ( self::ACTIONS as $do ) {
			add_action( 'admin_post_drxh_scan_' . $do, array( __CLASS__, 'do_' . $do ) );
		}
	}

	/**
	 * Who may see and use the scan: those who manage the site, and on a network only its administrators (the scan
	 * reads every site, and a repair writes WordPress files that all sites share).
	 *
	 * @return bool
	 */
	public static function may() {
		return current_user_can( 'manage_options' ) && ( ! is_multisite() || is_super_admin() );
	}

	/**
	 * Only those who may use the scan, and only from the screen's own form.
	 *
	 * @param string $do The button.
	 */
	private static function guard( $do ) {
		if ( ! self::may() ) {
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'drxh_scan_' . $do );
		self::$doing = (string) $do;
	}

	/**
	 * Back to the screen with a message.
	 *
	 * @param string $msg    The message.
	 * @param string $state  success, warning, error or info.
	 * @param string $anchor Where on the screen.
	 */
	private static function back( $msg, $state = 'success', $anchor = '' ) {
		DoctorX_Hardening_Hold::put_for( get_current_user_id(), 'scan_msg', array( 'msg' => (string) $msg, 'state' => (string) $state ), 5 * MINUTE_IN_SECONDS );
		wp_safe_redirect( DoctorX_Hardening_Scan::url() . ( '' !== $anchor ? '#' . $anchor : '' ) );
		exit;
	}

	/**
	 * A posted field, sanitized as it is read (plain text, or lines kept for a box of lines).
	 *
	 * @param string $key   Name.
	 * @param bool   $lines Keep line breaks.
	 * @return string
	 */
	private static function posted( $key, $lines = false ) {
		// Only the form whose nonce guard() checked: its nonce is checked here again.
		if ( '' === self::$doing || ! isset( $_POST[ $key ], $_REQUEST['_wpnonce'] ) || ! is_string( $_POST[ $key ] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_REQUEST['_wpnonce'] ) ), 'drxh_scan_' . self::$doing ) ) {
			return '';
		}
		return $lines ? sanitize_textarea_field( wp_unslash( $_POST[ $key ] ) ) : sanitize_text_field( wp_unslash( $_POST[ $key ] ) );
	}

	/* ------------------------------------------------------------------ buttons */

	/** Save the settings. */
	public static function do_save() {
		self::guard( 'save' );
		$labels = DoctorX_Hardening_Scan_Checks::labels();
		$ticks  = array();
		foreach ( array_keys( $labels ) as $k ) {
			if ( '1' === self::posted( 'drxh_scan_tick_' . $k ) ) {
				$ticks[] = $k;
			}
		}
		$alert   = self::posted( 'drxh_scan_alert' );
		$exclude = self::posted( 'drxh_scan_exclude', true );
		$lines   = array();
		foreach ( explode( "\n", str_replace( "\r", '', $exclude ) ) as $line ) {
			$line = trim( $line );
			if ( '' !== $line && count( $lines ) < 200 ) {
				$lines[] = $line;
			}
		}
		DoctorX_Hardening_Scan::save(
			array(
				'on'        => '1' === self::posted( 'drxh_scan_on' ) ? 1 : 0,
				'hour'      => max( 0, min( 23, (int) self::posted( 'drxh_scan_hour' ) ) ),
				'ticks'     => $ticks,
				'alert'     => isset( DoctorX_Hardening_Scan::LEVELS[ $alert ] ) ? $alert : '',
				'leave_out' => implode( "\n", $lines ),
				'outside'   => '1' === self::posted( 'drxh_scan_outside' ) ? 1 : 0,
			)
		);
		$key = trim( self::posted( 'drxh_scan_gsb_key' ) );
		if ( '1' === self::posted( 'drxh_scan_gsb_forget' ) ) {
			DoctorX_Hardening_Activity_Vault::put( 'scan_gsb', '' );
		} elseif ( '' !== $key ) {
			DoctorX_Hardening_Activity_Vault::put( 'scan_gsb', $key );
		}
		self::back( __( 'The scan settings were saved.', 'doctorx-hardening' ), 'success', 'drx-scan-settings' );
	}

	/** Scan now. */
	public static function do_now() {
		self::guard( 'now' );
		// A scan under way with no step asked for (see carry_on()) is carried on: it is the scan under way.
		$r = DoctorX_Hardening_Scan::carry_on() ? false : DoctorX_Hardening_Scan::start( 'button' );
		if ( 'busy' === $r ) {
			self::back( __( 'The scan that was stopped is still ending its last step. Press "Scan now" again in a minute.', 'doctorx-hardening' ), 'info' );
		}
		if ( true !== $r ) {
			self::back( __( 'A scan is already under way.', 'doctorx-hardening' ), 'info' );
		}
		DoctorX_Hardening_Scan::next_step();
		self::back( __( 'The scan started. It works in small steps in the background, so you may leave this screen. Reload it to see how far it is.', 'doctorx-hardening' ) );
	}

	/** Stop the scan under way. */
	public static function do_stop() {
		self::guard( 'stop' );
		if ( ! DoctorX_Hardening_Scan::stop() ) {
			self::back( __( 'No scan was under way any more: it had just finished, or was stopped already. The issues shown are from the last finished scan.', 'doctorx-hardening' ), 'info' );
		}
		self::back( __( 'The scan was stopped. The issues shown are from the last finished scan.', 'doctorx-hardening' ), 'info' );
	}

	/** Ignore an issue. */
	public static function do_ignore() {
		self::guard( 'ignore' );
		$how  = self::posted( 'how' );
		$done = DoctorX_Hardening_Scan::ignore( sanitize_key( self::posted( 'id' ) ), 'always' === $how ? 'always' : 'changed' );
		if ( null === $done ) {
			self::back( __( 'Another request is changing the list of ignored issues. Try again in two minutes.', 'doctorx-hardening' ), 'warning', 'drx-scan-issues' );
		}
		if ( ! $done ) {
			self::back( __( 'That issue is no longer in the list. Run the scan again.', 'doctorx-hardening' ), 'warning', 'drx-scan-issues' );
		}
		self::back( 'always' === $how ? __( 'The issue is ignored from now on.', 'doctorx-hardening' ) : __( 'The issue is ignored until it changes.', 'doctorx-hardening' ), 'success', 'drx-scan-issues' );
	}

	/** Show an ignored issue again. */
	public static function do_unignore() {
		self::guard( 'unignore' );
		if ( null === DoctorX_Hardening_Scan::unignore( sanitize_key( self::posted( 'id' ) ) ) ) {
			self::back( __( 'Another request is changing the list of ignored issues. Try again in two minutes.', 'doctorx-hardening' ), 'warning', 'drx-scan-ignored' );
		}
		self::back( __( 'The issue is shown again.', 'doctorx-hardening' ), 'success', 'drx-scan-ignored' );
	}

	/** Restore a WordPress file from WordPress.org (a copy is kept first). */
	public static function do_restore() {
		self::guard( 'restore' );
		$r = DoctorX_Hardening_Scan::restore( sanitize_key( self::posted( 'id' ) ) );
		self::back( is_wp_error( $r ) ? $r->get_error_message() : $r, is_wp_error( $r ) ? 'error' : 'success', 'drx-scan-issues' );
	}

	/* ------------------------------------------------------------------ the screen */

	/**
	 * A small form with one button.
	 *
	 * @param string $do     The action.
	 * @param string $label  The button.
	 * @param array  $fields Hidden fields.
	 * @param string $class  Button class.
	 */
	private static function button( $do, $label, array $fields = array(), $class = 'secondary' ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="drx-scan-btn">';
		echo '<input type="hidden" name="action" value="' . esc_attr( 'drxh_scan_' . $do ) . '">';
		foreach ( $fields as $k => $v ) {
			echo '<input type="hidden" name="' . esc_attr( $k ) . '" value="' . esc_attr( $v ) . '">';
		}
		wp_nonce_field( 'drxh_scan_' . $do, '_wpnonce', false );
		submit_button( $label, $class . ' small', 'submit', false );
		echo '</form>';
	}

	/**
	 * A moment, in the site's own time.
	 *
	 * @param int $at The moment.
	 * @return string
	 */
	private static function when( $at ) {
		return wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $at );
	}

	/** Settings → Hardening → Scan. */
	public static function render() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		if ( ! self::may() ) {
			echo '<div id="drx-scan"><h2>' . esc_html__( 'Security Scan', 'doctorx-hardening' ) . '</h2><p id="drx-scan-network">' . esc_html__( 'The scan reads every site of the network and can restore WordPress files they all share, so only network administrators can use it.', 'doctorx-hardening' ) . '</p></div>';
			return;
		}
		$msg = DoctorX_Hardening_Hold::take_for( get_current_user_id(), 'scan_msg' );
		if ( is_array( $msg ) ) {
			echo '<div class="notice notice-' . esc_attr( in_array( $msg['state'], array( 'success', 'warning', 'error', 'info' ), true ) ? $msg['state'] : 'info' ) . '" id="drx-scan-msg" role="status"><p>' . esc_html( $msg['msg'] ) . '</p></div>';
		}
		echo '<div id="drx-scan">';
		echo '<h2>' . esc_html__( 'Security Scan', 'doctorx-hardening' ) . '</h2>';
		if ( ! DoctorX_Hardening_Scan::here() ) {
			$main = get_admin_url( get_main_site_id(), 'options-general.php?page=' . DoctorX_Hardening_Admin::SLUG . '&tab=' . DoctorX_Hardening_Scan::TAB );
			echo '<p id="drx-scan-network">' . esc_html__( 'The sites of a network share their files, so the scan runs on the main site only and checks every site\'s posts, settings and administrators from there.', 'doctorx-hardening' ) . ' <a href="' . esc_url( $main ) . '">' . esc_html__( 'Open the scan on the main site', 'doctorx-hardening' ) . '</a></p></div>';
			return;
		}
		DoctorX_Hardening_Scan::snapshot();
		echo '<p class="description">' . esc_html__( 'The scan looks for changed WordPress files, changed plugins, known malware, harmful links in posts and comments, odd settings and administrators, old versions, weak passwords, and files the web server shows that it should not. It only lists what it finds: nothing is deleted or changed unless you press a button.', 'doctorx-hardening' ) . '</p>';

		self::render_status();
		self::render_issues();
		self::render_notes();
		self::render_settings();
		echo '</div>';
	}

	/** Under way, or when the last scan ran, and the buttons. */
	private static function render_status() {
		$st     = DoctorX_Hardening_Scan::state();
		$row    = DoctorX_Hardening_Scan::issues();
		$labels = DoctorX_Hardening_Scan_Checks::labels();
		echo '<div id="drx-scan-status">';
		if ( $st ) {
			$check = isset( $st['todo'][ $st['i'] ] ) ? $st['todo'][ $st['i'] ] : '';
			/* translators: 1: number of the check, 2: number of checks, 3: name of the check */
			echo '<p><strong>' . esc_html__( 'A scan is under way.', 'doctorx-hardening' ) . '</strong> ' . esc_html( sprintf( __( 'Check %1$d of %2$d: %3$s.', 'doctorx-hardening' ), min( (int) $st['i'] + 1, count( $st['todo'] ) ), count( $st['todo'] ), isset( $labels[ $check ] ) ? $labels[ $check ] : $check ) );
			/* translators: 1: number of files, 2: how long ago */
			echo ' ' . esc_html( sprintf( __( 'Files read so far: %1$s. Started %2$s ago.', 'doctorx-hardening' ), number_format_i18n( (int) $st['files'] ), human_time_diff( (int) $st['started'] ) ) );
			if ( ! empty( $st['over'] ) ) {
				/* translators: %s: how long ago */
				echo ' ' . esc_html( sprintf( __( 'It started over %s ago, when what it reads was changed in Settings: the files are counted from then.', 'doctorx-hardening' ), human_time_diff( (int) $st['over'] ) ) );
			}
			echo '</p>';
			self::button( 'stop', __( 'Stop the scan', 'doctorx-hardening' ) );
		} else {
			$failed = DoctorX_Hardening_Scan::failed();
			if ( $failed ) {
				$says = array(
					'none'   => __( 'three steps in a row ended while it wrote them (PHP stopped them, on an error or at a time or memory limit of the server, or they ran over two minutes). No scan finished before it, so there are no results yet. Should the next scan end the same way, ask your host to raise the memory or time limit of PHP.', 'doctorx-hardening' ),
					'start'  => __( 'three steps in a row ended while it wrote them (PHP stopped them, on an error or at a time or memory limit of the server, or they ran over two minutes). The results below are those of an earlier start of its own, saved before it started again (what it reads was changed in Settings while it ran). Should the next scan end the same way, ask your host to raise the memory or time limit of PHP.', 'doctorx-hardening' ),
					'before' => __( 'three steps in a row ended while it wrote them (PHP stopped them, on an error or at a time or memory limit of the server, or they ran over two minutes). The results below are from the scan before. Should the next scan end the same way, ask your host to raise the memory or time limit of PHP.', 'doctorx-hardening' ),
				);
				/* translators: %s: date and time */
				echo '<p><strong>' . esc_html( sprintf( __( 'The scan of %s could not save its results:', 'doctorx-hardening' ), self::when( $failed['at'] ) ) ) . '</strong> ' . esc_html( $says[ DoctorX_Hardening_Scan::kept( $failed, $row ) ] ) . '</p>';
			}
			if ( ! empty( $row['at'] ) ) {
				/* translators: 1: date and time, 2: how long it took */
				echo '<p>' . esc_html( sprintf( __( 'Last scan: %1$s (it took %2$s).', 'doctorx-hardening' ), self::when( $row['at'] ), human_time_diff( (int) $row['started'], (int) $row['at'] ) ) );
				/* translators: %s: number of files */
				echo ' ' . esc_html( sprintf( __( 'Files read: %s.', 'doctorx-hardening' ), number_format_i18n( (int) $row['files'] ) ) );
				if ( ! empty( $row['again'] ) ) {
					/* translators: %d: how many times */
					echo ' ' . esc_html( sprintf( _n( 'It started over %d time while it ran, when what it reads was changed in Settings: the files read are those from its last start.', 'It started over %d times while it ran, when what it reads was changed in Settings: the files read are those from its last start.', (int) $row['again'], 'doctorx-hardening' ), (int) $row['again'] ) );
				}
				if ( ! empty( $row['skipped'] ) ) {
					/* translators: %s: number of files */
					echo ' ' . esc_html( sprintf( __( 'Files skipped as too big to read: %s.', 'doctorx-hardening' ), number_format_i18n( (int) $row['skipped'] ) ) );
				}
				echo '</p>';
			} elseif ( ! $failed ) {
				echo '<p>' . esc_html__( 'No scan has run yet.', 'doctorx-hardening' ) . '</p>';
			}
			self::button( 'now', __( 'Scan now', 'doctorx-hardening' ), array(), 'primary' );
		}
		$next = wp_next_scheduled( DoctorX_Hardening_Scan::HOOK );
		echo '<p class="description">' . esc_html(
			$next
				/* translators: %s: date and time */
				? sprintf( __( 'The next daily scan starts %s.', 'doctorx-hardening' ), self::when( $next ) )
				: __( 'The daily scan is off. Switch it on below, or press "Scan now" when you want one.', 'doctorx-hardening' )
		) . '</p>';
		echo '</div>';
	}

	/** The issues of the last scan. */
	private static function render_issues() {
		$row    = DoctorX_Hardening_Scan::issues();
		$split  = DoctorX_Hardening_Scan::split();
		$labels = DoctorX_Hardening_Scan_Checks::labels();
		echo '<h3 id="drx-scan-issues">' . esc_html__( 'Issues', 'doctorx-hardening' ) . '</h3>';
		if ( empty( $row['at'] ) ) {
			echo '<p>' . esc_html__( 'Issues show here after the first scan.', 'doctorx-hardening' ) . '</p>';
			return;
		}
		if ( ! $split['open'] ) {
			echo '<p id="drx-scan-none">' . esc_html__( 'No open issues.', 'doctorx-hardening' ) . '</p>';
		} else {
			echo '<table class="widefat striped drx-scan-table" id="drx-scan-open"><thead><tr><th scope="col">' . esc_html__( 'Level', 'doctorx-hardening' ) . '</th><th scope="col">' . esc_html__( 'What was found', 'doctorx-hardening' ) . '</th><th scope="col">' . esc_html__( 'How to fix it', 'doctorx-hardening' ) . '</th><th scope="col">' . esc_html__( 'Actions', 'doctorx-hardening' ) . '</th></tr></thead><tbody>';
			foreach ( $split['open'] as $id => $i ) {
				echo '<tr id="' . esc_attr( 'drx-scan-' . $id ) . '"><td><span class="' . esc_attr( 'drx-scan-level drx-scan-' . $i['level'] ) . '">' . esc_html( DoctorX_Hardening_Scan::level_label( $i['level'] ) ) . '</span></td>';
				echo '<td><strong>' . esc_html( $i['what'] ) . '</strong>';
				if ( '' !== $i['where'] ) {
					echo '<br><code>' . esc_html( $i['where'] ) . '</code>';
				}
				echo '<br><span class="description">' . esc_html( isset( $labels[ $i['check'] ] ) ? $labels[ $i['check'] ] : $i['check'] ) . '</span></td>';
				echo '<td>' . esc_html( $i['fix'] ) . '</td><td>';
				if ( 'core' === $i['repair'] && empty( $i['fixed'] ) ) {
					self::button( 'restore', __( 'Restore from WordPress.org', 'doctorx-hardening' ), array( 'id' => $id ), 'primary' );
				} elseif ( ! empty( $i['fixed'] ) ) {
					echo '<p>' . esc_html__( 'Restored. The next scan checks it again.', 'doctorx-hardening' ) . '</p>';
				}
				self::button( 'ignore', __( 'Ignore until it changes', 'doctorx-hardening' ), array( 'id' => $id, 'how' => 'changed' ) );
				self::button( 'ignore', __( 'Ignore always', 'doctorx-hardening' ), array( 'id' => $id, 'how' => 'always' ) );
				echo '</td></tr>';
			}
			echo '</tbody></table>';
		}
		if ( ! empty( $row['more'] ) ) {
			/* translators: %s: number of issues */
			echo '<p>' . esc_html( sprintf( __( 'There were %s more issues than the list keeps. Fix or ignore some, then scan again.', 'doctorx-hardening' ), number_format_i18n( (int) $row['more'] ) ) ) . '</p>';
		}
		if ( $split['ignored'] ) {
			echo '<details id="drx-scan-ignored"><summary>' . esc_html(
				/* translators: %s: number of issues */
				sprintf( __( 'Ignored issues (%s)', 'doctorx-hardening' ), number_format_i18n( count( $split['ignored'] ) ) )
			) . '</summary><table class="widefat striped drx-scan-table"><tbody>';
			$ignored = DoctorX_Hardening_Scan::ignored();
			foreach ( $split['ignored'] as $id => $i ) {
				$how = isset( $ignored[ $id ]['how'] ) && 'always' === $ignored[ $id ]['how'] ? __( 'ignored always', 'doctorx-hardening' ) : __( 'ignored until it changes', 'doctorx-hardening' );
				echo '<tr><td>' . esc_html( DoctorX_Hardening_Scan::level_label( $i['level'] ) ) . '</td><td>' . esc_html( $i['what'] ) . ( '' !== $i['where'] ? '<br><code>' . esc_html( $i['where'] ) . '</code>' : '' ) . '</td><td>' . esc_html( $how ) . '</td><td>';
				self::button( 'unignore', __( 'Show again', 'doctorx-hardening' ), array( 'id' => $id ) );
				echo '</td></tr>';
			}
			echo '</tbody></table></details>';
		}
	}

	/** What each check did: checked, or not checked and why. */
	private static function render_notes() {
		$row = DoctorX_Hardening_Scan::issues();
		if ( empty( $row['notes'] ) ) {
			return;
		}
		$labels = DoctorX_Hardening_Scan_Checks::labels();
		echo '<details id="drx-scan-notes"><summary>' . esc_html__( 'What each check did', 'doctorx-hardening' ) . '</summary><table class="widefat striped drx-scan-table"><tbody>';
		foreach ( (array) $row['notes'] as $check => $n ) {
			echo '<tr><th scope="row">' . esc_html( isset( $labels[ $check ] ) ? $labels[ $check ] : $check ) . '</th><td>' . esc_html( 'not' === $n['state'] ? __( 'Not checked', 'doctorx-hardening' ) : __( 'Checked', 'doctorx-hardening' ) ) . '</td><td>' . esc_html( $n['text'] ) . '</td></tr>';
		}
		echo '</tbody></table></details>';
	}

	/** The settings form. */
	private static function render_settings() {
		$s      = DoctorX_Hardening_Scan::settings();
		$labels = DoctorX_Hardening_Scan_Checks::labels();
		echo '<h3 id="drx-scan-settings">' . esc_html__( 'Settings', 'doctorx-hardening' ) . '</h3>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="drx-scan-form">';
		echo '<input type="hidden" name="action" value="drxh_scan_save">';
		wp_nonce_field( 'drxh_scan_save' );
		echo '<table class="form-table" role="presentation"><tbody>';

		echo '<tr><th scope="row">' . esc_html__( 'Daily scan', 'doctorx-hardening' ) . '</th><td>';
		echo '<label for="drx-scan-on"><input type="checkbox" id="drx-scan-on" name="drxh_scan_on" value="1"' . checked( ! empty( $s['on'] ), true, false ) . '> ' . esc_html__( 'Scan once a day', 'doctorx-hardening' ) . '</label> ';
		echo '<label for="drx-scan-hour">' . esc_html__( 'at', 'doctorx-hardening' ) . ' <select id="drx-scan-hour" name="drxh_scan_hour">';
		for ( $h = 0; $h < 24; $h++ ) {
			echo '<option value="' . esc_attr( (string) $h ) . '"' . selected( (int) $s['hour'], $h, false ) . '>' . esc_html( sprintf( '%02d:07', $h ) ) . '</option>';
		}
		echo '</select></label>';
		echo '<p class="description">' . esc_html__( 'Pick a quiet hour of your site\'s own time. The scan works in small steps of about 15 seconds, so visitors do not notice it.', 'doctorx-hardening' ) . '</p></td></tr>';

		echo '<tr><th scope="row">' . esc_html__( 'Checks', 'doctorx-hardening' ) . '</th><td><fieldset><legend class="screen-reader-text">' . esc_html__( 'Checks', 'doctorx-hardening' ) . '</legend>';
		foreach ( $labels as $k => $label ) {
			echo '<label for="' . esc_attr( 'drx-scan-tick-' . $k ) . '"><input type="checkbox" id="' . esc_attr( 'drx-scan-tick-' . $k ) . '" name="' . esc_attr( 'drxh_scan_tick_' . $k ) . '" value="1"' . checked( in_array( $k, $s['ticks'], true ), true, false ) . '> ' . esc_html( $label ) . '</label><br>';
		}
		echo '</fieldset></td></tr>';

		echo '<tr><th scope="row"><label for="drx-scan-alert">' . esc_html__( 'Alert', 'doctorx-hardening' ) . '</label></th><td><select id="drx-scan-alert" name="drxh_scan_alert">';
		echo '<option value=""' . selected( $s['alert'], '', false ) . '>' . esc_html__( 'No alert', 'doctorx-hardening' ) . '</option>';
		foreach ( array( 'critical', 'high', 'medium', 'low' ) as $l ) {
			/* translators: %s: a level, such as High */
			echo '<option value="' . esc_attr( $l ) . '"' . selected( $s['alert'], $l, false ) . '>' . esc_html( sprintf( __( 'New issues at level %s and higher', 'doctorx-hardening' ), DoctorX_Hardening_Scan::level_label( $l ) ) ) . '</option>';
		}
		echo '</select><p class="description">' . esc_html__( 'New issues are passed once per scan to the plugin\'s security alerts, which send them where you chose there. The scan sends no mail itself.', 'doctorx-hardening' ) . '</p></td></tr>';

		echo '<tr><th scope="row"><label for="drx-scan-exclude">' . esc_html__( 'Leave out', 'doctorx-hardening' ) . '</label></th><td><textarea id="drx-scan-exclude" name="drxh_scan_exclude" rows="4" cols="60" class="large-text code">' . esc_textarea( $s['leave_out'] ) . '</textarea>';
		echo '<p class="description">' . esc_html__( 'Files and folders the scan does not read, one per line, from the WordPress folder (such as wp-content/cache/ or *.log) or as a full path.', 'doctorx-hardening' ) . '</p></td></tr>';

		echo '<tr><th scope="row">' . esc_html__( 'Outside WordPress', 'doctorx-hardening' ) . '</th><td><label for="drx-scan-outside"><input type="checkbox" id="drx-scan-outside" name="drxh_scan_outside" value="1"' . checked( ! empty( $s['outside'] ), true, false ) . '> ' . esc_html__( 'Also read the other folders in the WordPress folder', 'doctorx-hardening' ) . '</label>';
		echo '<p class="description">' . esc_html__( 'The malware check always reads wp-content, the PHP files in the WordPress folder (such as wp-config.php) and its .well-known and cgi-bin folders. Tick this to read every other folder there too (all but wp-admin and wp-includes), such as a tool or an old copy of the site someone left there.', 'doctorx-hardening' ) . '</p></td></tr>';

		$state = DoctorX_Hardening_Activity_Vault::state( 'scan_gsb' );
		$said  = array(
			'none'   => __( 'No key kept.', 'doctorx-hardening' ),
			'kept'   => __( 'A key is kept (sealed, it is not shown again).', 'doctorx-hardening' ),
			'broken' => __( 'A key is kept, but it cannot be opened on this site any more: enter it again.', 'doctorx-hardening' ),
		);
		echo '<tr><th scope="row"><label for="drx-scan-gsb">' . esc_html__( 'Google Safe Browsing key', 'doctorx-hardening' ) . '</label></th><td>';
		echo '<input type="password" autocomplete="new-password" id="drx-scan-gsb" name="drxh_scan_gsb_key" value="" size="40"> <span class="description">' . esc_html( $said[ $state ] ) . '</span>';
		if ( 'none' !== $state ) {
			echo '<br><label for="drx-scan-gsb-forget"><input type="checkbox" id="drx-scan-gsb-forget" name="drxh_scan_gsb_forget" value="1"> ' . esc_html__( 'Remove the key', 'doctorx-hardening' ) . '</label>';
		}
		echo '<p class="description">' . esc_html__( 'Optional, for the Google Safe Browsing check: your own free key from the Google Cloud console (Safe Browsing API). Without a key that check says "not checked". The scan sends Google your site\'s address and the addresses your posts link to, nothing else.', 'doctorx-hardening' ) . '</p></td></tr>';

		echo '</tbody></table>';
		submit_button( __( 'Save', 'doctorx-hardening' ) );
		echo '</form>';
	}
}
