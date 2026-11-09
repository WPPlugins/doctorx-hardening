<?php
/**
 * History insights: what Simple History shows in its "History Insights" sidebar and its "Stats & Summaries" page
 * (including the boxes and date ranges it keeps for Premium): events today / this week / this month, events per day
 * as a chart, a calendar of the period, events per kind, the most active people, sign-ins (good and failed, and how
 * the failed ones came), plugins, users, posts and pages, media and notes in numbers, the posts and pages with the
 * most events, and who is signed in right now.
 *
 * Plain HTML and an inline SVG drawn here: nothing is loaded from elsewhere. Each figure has its numbers in a table
 * underneath too. Only what the reader may read is counted (an editor's insights leave sign-ins and plugins out).
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Activity_Insights {

	const SLUG = 'drxh-activity-insights';

	/** @return array<string,array{0:string,1:int}> The periods offered: label, days (0 = everything kept). */
	public static function ranges() {
		return array(
			'today' => array( __( 'Today', 'doctorx-hardening' ), 1 ),
			'7'     => array( __( 'Last 7 days', 'doctorx-hardening' ), 7 ),
			'30'    => array( __( 'Last 30 days', 'doctorx-hardening' ), 30 ),
			'90'    => array( __( 'Last 3 months', 'doctorx-hardening' ), 90 ),
			'180'   => array( __( 'Last 6 months', 'doctorx-hardening' ), 180 ),
			'365'   => array( __( 'Last year', 'doctorx-hardening' ), 365 ),
			'all'   => array( __( 'Everything kept', 'doctorx-hardening' ), 0 ),
		);
	}

	/** @return array<string,string> The periods the richer screen adds. */
	public static function more_ranges() {
		if ( empty( DoctorX_Hardening_Activity::settings()['richer'] ) ) {
			return array();
		}
		return array(
			'this_year' => __( 'This year', 'doctorx-hardening' ),
			'last_year' => __( 'Last year', 'doctorx-hardening' ),
			'custom'    => __( 'Dates of my choice', 'doctorx-hardening' ),
		);
	}

	public static function url( $args = array() ) {
		return add_query_arg( array_merge( array( 'page' => self::SLUG ), $args ), admin_url( DoctorX_Hardening_Activity_Admin::sub_base() ) );
	}

	/**
	 * The values for the SQL that turns an event's time (last_at, UTC) into the website's own time between two moments:
	 * the offset from UTC that held at each event's own moment (a change of clocks between the two is a step). The SQL
	 * is "CASE WHEN last_at < %s THEN DATE_ADD(last_at, INTERVAL %d SECOND) ... ELSE DATE_ADD(last_at, INTERVAL %d
	 * SECOND) END", with one WHEN for each step (see data()).
	 *
	 * @param DateTimeZone $tz    The website's time zone.
	 * @param int          $begin First moment (Unix time).
	 * @param int          $end   Last moment (Unix time).
	 * @return array { cuts: array( array( moment (UTC, Y-m-d H:i:s), offset before it ), ... ), after: offset after the last }
	 */
	public static function local_steps( DateTimeZone $tz, $begin, $end ) {
		$steps = self::offsets( $tz, (int) min( $begin, $end ), (int) max( $begin, $end ) );
		$cuts  = array();
		$cur   = $steps[0][1]; // The offset at the first moment (and before it).
		foreach ( $steps as $step ) {
			$cuts[] = array( gmdate( 'Y-m-d H:i:s', $step[0] ), $cur );
			$cur    = $step[1];
		}
		return array(
			'cuts'  => $cuts,
			'after' => $cur,
		);
	}

	/**
	 * The offsets from UTC a time zone has between two moments: array( array( moment, offset ), ... ), the first at the
	 * first moment, then one at each change of clocks. Found from the offset PHP gives at each day's moment, narrowed to
	 * the second where it changes (no zone changes its clocks twice within a day). The zone's own list of changes is not
	 * used: a PHP built on a time-zone database that keeps only past changes leaves the future ones out of it. A fixed
	 * offset ("UTC+5") or UTC has one step; 30 days take about 30 look-ups, ten years about 3,700 (a few milliseconds).
	 *
	 * @param DateTimeZone $tz    Zone.
	 * @param int          $begin First moment.
	 * @param int          $end   Last moment.
	 * @return array[]
	 */
	public static function offsets( DateTimeZone $tz, $begin, $end ) {
		$begin = max( 0, (int) $begin ); // (A stored time before 1970 is not a real event: it takes 1970's offset.)
		$end   = max( $begin, (int) $end );
		$at    = static function ( $t ) use ( $tz ) {
			return (int) $tz->getOffset( new DateTimeImmutable( '@' . (int) $t ) );
		};
		$out  = array( array( $begin, $at( $begin ) ) );
		$prev = $out[0][1];
		if ( 1 === preg_match( '/^[+-]\d\d:\d\d$/', $tz->getName() ) ) {
			return $out; // A fixed offset.
		}
		for ( $t = $begin; $t < $end; $t = $u ) {
			$u = min( $end, $t + DAY_IN_SECONDS );
			$o = $at( $u );
			if ( $o === $prev ) {
				continue;
			}
			$lo = $t;
			$hi = $u;
			while ( $hi - $lo > 1 ) {
				$mid = intdiv( $lo + $hi, 2 );
				if ( $at( $mid ) === $prev ) {
					$lo = $mid;
				} else {
					$hi = $mid;
				}
			}
			$out[] = array( $hi, $o );
			$prev  = $o;
		}
		return $out;
	}

	/**
	 * Everything the screen shows, for a period (the website's own days).
	 *
	 * @param string $range A key of ranges().
	 * @return array
	 */
	public static function data( $range, array $custom = array() ) {
		global $wpdb;
		$ranges = self::ranges();
		$more   = self::more_ranges();
		$range  = isset( $ranges[ $range ] ) || isset( $more[ $range ] ) ? $range : '30';
		$tz     = wp_timezone();
		$today  = new DateTimeImmutable( 'today', $tz );
		$until  = null; // The day after the period's last day (null: up to now).
		if ( isset( $more[ $range ] ) ) {
			// 0.5.0 (with the richer screen): this year, last year, or any dates (Simple History Premium's ranges).
			$year = (int) $today->format( 'Y' );
			if ( 'this_year' === $range ) {
				$from = $today->setDate( $year, 1, 1 );
			} elseif ( 'last_year' === $range ) {
				$from  = $today->setDate( $year - 1, 1, 1 );
				$until = $today->setDate( $year, 1, 1 );
			} else {
				$f     = isset( $custom['from'] ) && preg_match( '/^\d{4}-\d{2}-\d{2}$/', (string) $custom['from'] ) ? (string) $custom['from'] : $today->modify( '-29 days' )->format( 'Y-m-d' );
				$t     = isset( $custom['to'] ) && preg_match( '/^\d{4}-\d{2}-\d{2}$/', (string) $custom['to'] ) ? (string) $custom['to'] : $today->format( 'Y-m-d' );
				$from  = new DateTimeImmutable( min( $f, $t ) . ' 00:00:00', $tz );
				$until = ( new DateTimeImmutable( max( $f, $t ) . ' 00:00:00', $tz ) )->modify( '+1 day' );
			}
		} else {
			$days = $ranges[ $range ][1];
			$from = 0 === $days ? null : $today->modify( '-' . ( $days - 1 ) . ' days' );
		}
		// Every query below has the same WHERE: the period ('' while it has no first or last day) and the kinds of events
		// the reader may see (0 while all). Every value goes through prepare().
		$table = DoctorX_Hardening_Activity::table();
		$first = $from ? $from->setTimezone( new DateTimeZone( 'UTC' ) )->format( 'Y-m-d H:i:s' ) : '';
		$after = $until ? $until->setTimezone( new DateTimeZone( 'UTC' ) )->format( 'Y-m-d H:i:s' ) : '';
		$l     = DoctorX_Hardening_Activity::readable_loggers();
		$lg    = true === $l ? array( '' ) : ( $l ? array_values( $l ) : array( '-' ) );
		$wv    = array_merge( array( $first, $first, $after, $after, true === $l ? 0 : 1 ), $lg );
		// Failed sign-ins: every message key that ends in login_failed (the pattern's "_" matches any one character, as before).
		$failed = '%login_failed';
		// phpcs:disable WordPress.DB.DirectDatabaseQuery
		$span   = $wpdb->get_row( $wpdb->prepare( "SELECT MIN(last_at) a, MAX(last_at) b FROM %i WHERE ( %s = '' OR last_at >= %s ) AND ( %s = '' OR last_at < %s ) AND ( %d = 0 OR logger IN (" . implode( ',', array_fill( 0, count( $lg ), '%s' ) ) . ') )', array_merge( array( $table ), $wv ) ) );
		$oldest = $span ? $span->a : null;
		// Each event in the website's own time, with the offset from UTC of its own moment: a period may span a change of
		// clocks, and with today's offset an event in the hour after (or before) midnight on the other side of it would be
		// counted on the neighbouring day and in the wrong hour. The changes looked at are those between the period's
		// first and last events (a long history has a step only for each change it holds).
		$begin  = $oldest ? (int) strtotime( $oldest . ' UTC' ) : time();
		$steps  = self::local_steps( $tz, $begin, $span && $span->b ? (int) strtotime( $span->b . ' UTC' ) : $begin );
		$cuts   = $steps['cuts'];
		$cv     = array();
		foreach ( $cuts as $cut ) {
			$cv = array_merge( $cv, $cut );
		}
		$cv[]   = $steps['after'];
		$total  = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COALESCE(SUM(count),0) FROM %i WHERE ( %s = '' OR last_at >= %s ) AND ( %s = '' OR last_at < %s ) AND ( %d = 0 OR logger IN (" . implode( ',', array_fill( 0, count( $lg ), '%s' ) ) . ') )', array_merge( array( $table ), $wv ) ) );
		if ( true === $l && '' === $first && '' === $after ) {
			// Every kind of event, all time: the people are read from the user_at index, one step per person.
			$people = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(DISTINCT user_id) FROM %i WHERE user_id > 0', $table ) );
		} elseif ( true === $l ) {
			// Every kind of event in a period: the people are counted from the user_at index alone.
			$people = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(DISTINCT user_id) FROM %i WHERE ( %s = '' OR last_at >= %s ) AND ( %s = '' OR last_at < %s ) AND user_id > 0", $table, $first, $first, $after, $after ) );
		} else {
			$people = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(DISTINCT user_id) FROM %i WHERE ( %s = '' OR last_at >= %s ) AND ( %s = '' OR last_at < %s ) AND ( %d = 0 OR logger IN (" . implode( ',', array_fill( 0, count( $lg ), '%s' ) ) . ') ) AND user_id > 0', array_merge( array( $table ), $wv ) ) );
		}
		$keys   = $wpdb->get_results( $wpdb->prepare( "SELECT message_key, SUM(count) n FROM %i WHERE ( %s = '' OR last_at >= %s ) AND ( %s = '' OR last_at < %s ) AND ( %d = 0 OR logger IN (" . implode( ',', array_fill( 0, count( $lg ), '%s' ) ) . ') ) GROUP BY message_key', array_merge( array( $table ), $wv ) ), OBJECT_K );
		$kinds  = $wpdb->get_results( $wpdb->prepare( "SELECT logger, SUM(count) n FROM %i WHERE ( %s = '' OR last_at >= %s ) AND ( %s = '' OR last_at < %s ) AND ( %d = 0 OR logger IN (" . implode( ',', array_fill( 0, count( $lg ), '%s' ) ) . ') ) GROUP BY logger ORDER BY n DESC, logger ASC', array_merge( array( $table ), $wv ) ) );
		$top    = $wpdb->get_results( $wpdb->prepare( "SELECT user_id, MAX(user_login) login, SUM(count) n FROM %i WHERE ( %s = '' OR last_at >= %s ) AND ( %s = '' OR last_at < %s ) AND ( %d = 0 OR logger IN (" . implode( ',', array_fill( 0, count( $lg ), '%s' ) ) . ') ) AND user_id > 0 GROUP BY user_id ORDER BY n DESC, login ASC, user_id ASC LIMIT 10', array_merge( array( $table ), $wv ) ) );
		$posts  = $wpdb->get_results( $wpdb->prepare( "SELECT object_id, MAX(object_type) type, MAX(object_name) name, SUM(count) n FROM %i WHERE ( %s = '' OR last_at >= %s ) AND ( %s = '' OR last_at < %s ) AND ( %d = 0 OR logger IN (" . implode( ',', array_fill( 0, count( $lg ), '%s' ) ) . ") ) AND logger = 'SimplePostLogger' AND object_id > 0 GROUP BY object_id ORDER BY n DESC, name ASC, object_id ASC LIMIT 10", array_merge( array( $table ), $wv ) ) );
		$xmlrpc = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COALESCE(SUM(count),0) FROM %i WHERE ( %s = '' OR last_at >= %s ) AND ( %s = '' OR last_at < %s ) AND ( %d = 0 OR logger IN (" . implode( ',', array_fill( 0, count( $lg ), '%s' ) ) . ") ) AND via = 'xmlrpc' AND message_key LIKE %s", array_merge( array( $table ), $wv, array( $failed ) ) ) );
		$addrs  = $wpdb->get_results( $wpdb->prepare( "SELECT ip, SUM(count) n FROM %i WHERE ( %s = '' OR last_at >= %s ) AND ( %s = '' OR last_at < %s ) AND ( %d = 0 OR logger IN (" . implode( ',', array_fill( 0, count( $lg ), '%s' ) ) . ") ) AND ip <> '' AND message_key LIKE %s GROUP BY ip ORDER BY n DESC, ip ASC LIMIT 10", array_merge( array( $table ), $wv, array( $failed ) ) ) );
		$perday = $wpdb->get_results( $wpdb->prepare( 'SELECT DATE(CASE' . implode( '', array_fill( 0, count( $cuts ), ' WHEN last_at < %s THEN DATE_ADD(last_at, INTERVAL %d SECOND)' ) ) . " ELSE DATE_ADD(last_at, INTERVAL %d SECOND) END) d, SUM(count) n, SUM(IF(message_key LIKE %s, count, 0)) f FROM %i WHERE ( %s = '' OR last_at >= %s ) AND ( %s = '' OR last_at < %s ) AND ( %d = 0 OR logger IN (" . implode( ',', array_fill( 0, count( $lg ), '%s' ) ) . ') ) GROUP BY d ORDER BY d', array_merge( $cv, array( $failed, $table ), $wv ) ), OBJECT_K );
		$hours  = array();
		$wdays  = array();
		if ( ! empty( DoctorX_Hardening_Activity::settings()['richer'] ) ) {
			// Busy hours and busy weekdays, in the website's own time.
			$hours = array_fill( 0, 24, 0 );
			foreach ( (array) $wpdb->get_results( $wpdb->prepare( 'SELECT HOUR(CASE' . implode( '', array_fill( 0, count( $cuts ), ' WHEN last_at < %s THEN DATE_ADD(last_at, INTERVAL %d SECOND)' ) ) . " ELSE DATE_ADD(last_at, INTERVAL %d SECOND) END) h, SUM(count) n FROM %i WHERE ( %s = '' OR last_at >= %s ) AND ( %s = '' OR last_at < %s ) AND ( %d = 0 OR logger IN (" . implode( ',', array_fill( 0, count( $lg ), '%s' ) ) . ') ) GROUP BY h', array_merge( $cv, array( $table ), $wv ) ) ) as $r ) {
				$hours[ (int) $r->h ] = (int) $r->n;
			}
			$wdays = array_fill( 0, 7, 0 );
			foreach ( (array) $wpdb->get_results( $wpdb->prepare( 'SELECT DAYOFWEEK(CASE' . implode( '', array_fill( 0, count( $cuts ), ' WHEN last_at < %s THEN DATE_ADD(last_at, INTERVAL %d SECOND)' ) ) . " ELSE DATE_ADD(last_at, INTERVAL %d SECOND) END) - 1 d, SUM(count) n FROM %i WHERE ( %s = '' OR last_at >= %s ) AND ( %s = '' OR last_at < %s ) AND ( %d = 0 OR logger IN (" . implode( ',', array_fill( 0, count( $lg ), '%s' ) ) . ') ) GROUP BY d', array_merge( $cv, array( $table ), $wv ) ) ) as $r ) {
				$wdays[ (int) $r->d ] = (int) $r->n;
			}
		}
		// The sidebar's three figures, whatever the period.
		$quick = array();
		foreach ( array( 1, 7, 30 ) as $d ) {
			$since       = $today->modify( '-' . ( $d - 1 ) . ' days' )->setTimezone( new DateTimeZone( 'UTC' ) )->format( 'Y-m-d H:i:s' );
			$quick[ $d ] = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COALESCE(SUM(count),0) FROM %i WHERE last_at >= %s AND ( %d = 0 OR logger IN (' . implode( ',', array_fill( 0, count( $lg ), '%s' ) ) . ') )', array_merge( array( $table, $since, true === $l ? 0 : 1 ), $lg ) ) );
		}
		// phpcs:enable
		$n = function ( $k ) use ( $keys ) {
			$sum = 0;
			foreach ( (array) $k as $one ) {
				$sum += isset( $keys[ $one ] ) ? (int) $keys[ $one ]->n : 0;
			}
			return $sum;
		};
		// Every day of the period, with nothing where nothing happened.
		$start = $from ? $from : ( $oldest ? ( new DateTimeImmutable( $oldest, new DateTimeZone( 'UTC' ) ) )->setTimezone( $tz )->setTime( 0, 0 ) : $today );
		$daily = array();
		$last  = $until ? min( $today, $until->modify( '-1 day' ) ) : $today;
		for ( $d = $start; $d <= $last; $d = $d->modify( '+1 day' ) ) {
			$k           = $d->format( 'Y-m-d' );
			$daily[ $k ] = array( isset( $perday[ $k ] ) ? (int) $perday[ $k ]->n : 0, isset( $perday[ $k ] ) ? (int) $perday[ $k ]->f : 0 );
			if ( count( $daily ) > 400 ) {
				break;
			}
		}
		return array(
			'range'   => $range,
			'from'    => $from ? $from->format( 'Y-m-d' ) : '',
			'until'   => $until ? $until->modify( '-1 day' )->format( 'Y-m-d' ) : '',
			'hours'   => $hours,
			'weekdays' => $wdays,
			'total'   => $total,
			'people'  => $people,
			'quick'   => $quick,
			'kinds'   => $kinds,
			'top'     => $top,
			'posts'   => $posts,
			'daily'   => $daily,
			'xmlrpc'  => $xmlrpc,
			'addrs'   => $addrs,
			'signins' => array(
				'good'    => $n( 'user_logged_in' ),
				'wrong'   => $n( array( 'user_login_failed', 'user_application_password_login_failed' ) ),
				'unknown' => $n( array( 'user_unknown_login_failed', 'user_application_password_unknown_login_failed' ) ),
				'code'    => $n( 'user_two_factor_login_failed' ),
			),
			'boxes'   => array(
				__( 'Plugins', 'doctorx-hardening' )         => array(
					__( 'Installations', 'doctorx-hardening' )  => $n( 'plugin_installed' ),
					__( 'Activations', 'doctorx-hardening' )    => $n( 'plugin_activated' ),
					__( 'Updates found', 'doctorx-hardening' )  => $n( 'plugin_update_available' ),
					__( 'Updates done', 'doctorx-hardening' )   => $n( array( 'plugin_updated', 'plugin_bulk_updated' ) ),
					__( 'Deactivations', 'doctorx-hardening' )  => $n( 'plugin_deactivated' ),
					__( 'Deletions', 'doctorx-hardening' )      => $n( 'plugin_deleted' ),
				),
				__( 'Users', 'doctorx-hardening' )           => array(
					__( 'Successful sign-ins', 'doctorx-hardening' ) => $n( 'user_logged_in' ),
					__( 'Failed sign-ins', 'doctorx-hardening' )     => $n( array( 'user_login_failed', 'user_unknown_login_failed', 'user_two_factor_login_failed', 'user_application_password_login_failed', 'user_application_password_unknown_login_failed' ) ),
					__( 'Profile updates', 'doctorx-hardening' )     => $n( 'user_updated_profile' ),
					__( 'Added users', 'doctorx-hardening' )         => $n( 'user_created' ),
					__( 'Removed users', 'doctorx-hardening' )       => $n( 'user_deleted' ),
				),
				__( 'Posts and pages', 'doctorx-hardening' ) => array(
					__( 'Created', 'doctorx-hardening' ) => $n( 'post_created' ),
					__( 'Updated', 'doctorx-hardening' ) => $n( 'post_updated' ),
					__( 'Trashed', 'doctorx-hardening' ) => $n( 'post_trashed' ),
					__( 'Deleted', 'doctorx-hardening' ) => $n( 'post_deleted' ),
				),
				__( 'Media', 'doctorx-hardening' )           => array(
					__( 'Uploads', 'doctorx-hardening' )   => $n( 'attachment_created' ),
					__( 'Edits', 'doctorx-hardening' )     => $n( array( 'attachment_updated', 'attachment_image_edited' ) ),
					__( 'Deletions', 'doctorx-hardening' ) => $n( 'attachment_deleted' ),
				),
				__( 'Notes', 'doctorx-hardening' )           => array(
					__( 'Notes added', 'doctorx-hardening' )    => $n( array( 'note_added', 'note_reply_added' ) ),
					__( 'Notes resolved', 'doctorx-hardening' ) => $n( 'note_resolved' ),
				),
			),
		);
	}

	/** @return array Who is signed in now (administrators only): name, sign-in, expiry, address. */
	public static function signed_in() {
		if ( ! current_user_can( 'list_users' ) ) {
			return array();
		}
		global $wpdb;
		// Up to 100 people with sign-in sessions, by name, read from the meta key's index (on a network: members of this
		// site only, as get_users() would). Each one's sessions are then read through WordPress.
		$people = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->prepare(
				'SELECT u.ID, u.display_name, u.user_login FROM %i m INNER JOIN %i u ON u.ID = m.user_id WHERE m.meta_key = %s'
				. ' AND ( %d = 0 OR EXISTS ( SELECT 1 FROM %i c WHERE c.user_id = m.user_id AND c.meta_key = %s ) ) ORDER BY u.user_login ASC LIMIT %d',
				$wpdb->usermeta,
				$wpdb->users,
				'session_tokens',
				is_multisite() ? 1 : 0,
				$wpdb->usermeta,
				$wpdb->get_blog_prefix() . 'capabilities',
				100
			)
		);
		$out = array();
		foreach ( (array) $people as $u ) {
			$tokens = get_user_meta( $u->ID, 'session_tokens', true );
			foreach ( is_array( $tokens ) ? $tokens : array() as $t ) {
				if ( ! is_array( $t ) || empty( $t['expiration'] ) || (int) $t['expiration'] < time() ) {
					continue;
				}
				$out[] = array(
					'name'   => $u->display_name . ' (' . $u->user_login . ')',
					'login'  => isset( $t['login'] ) ? (int) $t['login'] : 0,
					'expiry' => (int) $t['expiration'],
					'ip'     => DoctorX_Hardening_Activity::can_see_ips() && isset( $t['ip'] ) ? (string) $t['ip'] : '',
				);
			}
		}
		usort(
			$out,
			static function ( $a, $b ) {
				return $b['login'] - $a['login'];
			}
		);
		return $out;
	}

	/**
	 * A bar's name: a day (Y-m-d) in the site's date format, or the key itself (the busy hours' "05:00"). A day is a date,
	 * so no time zone moves it (as noon UTC formatted in the website's zone did, a day late east of UTC+12).
	 *
	 * @param string $key    The bar's key.
	 * @param string $format Date format.
	 * @return string
	 */
	public static function bar_label( $key, $format ) {
		$key = (string) $key;
		if ( ! preg_match( '/^\d{4}-\d{2}-\d{2}$/', $key ) ) {
			return $key;
		}
		$ts = strtotime( $key . ' 12:00:00 UTC' );
		return $ts ? (string) wp_date( $format, $ts, new DateTimeZone( 'UTC' ) ) : $key;
	}

	/**
	 * Bars as an inline SVG, one per day, with each day's number on hover and in the table below.
	 *
	 * @param array  $series date => number.
	 * @param string $label  What the numbers are.
	 * @param string $id     Element id.
	 * @return string
	 */
	public static function svg_bars( array $series, $label, $id ) {
		$max = max( 1, max( $series ? array_values( $series ) : array( 0 ) ) );
		$n   = max( 1, count( $series ) );
		$w   = 720;
		$h   = 140;
		$gap = $n > 120 ? 0 : 2;
		$bw  = max( 1, ( $w - 40 - $gap * ( $n - 1 ) ) / $n );
		$out = '<svg id="' . esc_attr( $id ) . '" role="img" viewBox="0 0 ' . $w . ' ' . ( $h + 24 ) . '" width="100%" style="max-width:' . $w . 'px;height:auto" aria-label="' . esc_attr( $label ) . '">';
		$out .= '<line x1="40" y1="' . $h . '" x2="' . $w . '" y2="' . $h . '" stroke="#c3c4c7" stroke-width="1"/>';
		$out .= '<text x="36" y="10" text-anchor="end" font-size="11" fill="#50575e">' . esc_html( number_format_i18n( $max ) ) . '</text><text x="36" y="' . $h . '" text-anchor="end" font-size="11" fill="#50575e">0</text>';
		$i = 0;
		foreach ( $series as $day => $v ) {
			$x   = 40 + $i * ( $bw + $gap );
			$bh  = $v > 0 ? max( 2, round( ( $h - 14 ) * $v / $max, 1 ) ) : 0;
			$tip = self::bar_label( $day, (string) get_option( 'date_format' ) ) . ': ' . number_format_i18n( $v );
			// A hit area as tall as the chart, so a short bar is easy to point at; the bar itself is drawn from the base line.
			$out .= '<g><title>' . esc_html( $tip ) . '</title><rect x="' . round( $x, 1 ) . '" y="0" width="' . round( max( $bw, 1 ), 1 ) . '" height="' . $h . '" fill="transparent"/>';
			if ( $bh > 0 ) {
				$out .= '<rect x="' . round( $x, 1 ) . '" y="' . ( $h - $bh ) . '" width="' . round( $bw, 1 ) . '" height="' . $bh . '" rx="' . ( $bw > 6 ? 2 : 0 ) . '" fill="#2271b1"/>';
			}
			$out .= '</g>';
			++$i;
		}
		$keys = array_keys( $series );
		if ( $keys ) {
			$out .= '<text x="40" y="' . ( $h + 16 ) . '" font-size="11" fill="#50575e">' . esc_html( self::bar_label( $keys[0], 'M j' ) ) . '</text>';
			$out .= '<text x="' . $w . '" y="' . ( $h + 16 ) . '" font-size="11" text-anchor="end" fill="#50575e">' . esc_html( self::bar_label( end( $keys ), 'M j' ) ) . '</text>';
		}
		return $out . '</svg>';
	}

	public static function render() {
		if ( ! current_user_can( DoctorX_Hardening_Activity::view_cap() ) ) {
			wp_die( esc_html__( 'You do not have permission to see this page.', 'doctorx-hardening' ) );
		}
		// The period to show (a link or the period form, sent with GET): it only chooses what this person, already allowed
		// to read the record, sees. Sanitized as read, nothing is changed, so there is no nonce to check.
		// phpcs:disable WordPress.Security.NonceVerification.Recommended
		$range = isset( $_GET['range'] ) ? sanitize_key( wp_unslash( (string) $_GET['range'] ) ) : '30';
		$d     = self::data( $range, array( 'from' => isset( $_GET['from'] ) ? sanitize_text_field( wp_unslash( (string) $_GET['from'] ) ) : '', 'to' => isset( $_GET['to'] ) ? sanitize_text_field( wp_unslash( (string) $_GET['to'] ) ) : '' ) );
		// phpcs:enable
		$max_k = 1;
		foreach ( $d['kinds'] as $k ) {
			$max_k = max( $max_k, (int) $k->n );
		}
		$fails = $d['signins']['wrong'] + $d['signins']['unknown'] + $d['signins']['code'];
		?>
		<div class="wrap" id="drx-activity-insights">
			<h1><?php esc_html_e( 'History insights', 'doctorx-hardening' ); ?></h1>
			<p><a href="<?php echo esc_url( DoctorX_Hardening_Activity_Admin::url() ); ?>">&larr; <?php esc_html_e( 'Back to the activity record', 'doctorx-hardening' ); ?></a></p>
			<form method="get" action="<?php echo esc_url( strtok( self::url(), '?' ) ); ?>">
				<input type="hidden" name="page" value="<?php echo esc_attr( self::SLUG ); ?>">
				<label for="drx-i-range"><?php esc_html_e( 'Period', 'doctorx-hardening' ); ?></label>
				<select id="drx-i-range" name="range" data-drxh-submit="1">
					<?php foreach ( self::ranges() as $k => $r ) : ?>
						<option value="<?php echo esc_attr( $k ); ?>" <?php selected( $d['range'], $k ); ?>><?php echo esc_html( $r[0] ); ?></option>
					<?php endforeach; ?>
					<?php foreach ( self::more_ranges() as $k => $r ) : ?>
						<option value="<?php echo esc_attr( $k ); ?>" <?php selected( $d['range'], $k ); ?>><?php echo esc_html( $r ); ?></option>
					<?php endforeach; ?>
				</select>
				<?php if ( self::more_ranges() ) : ?>
					<label><?php esc_html_e( 'From', 'doctorx-hardening' ); ?> <input type="date" name="from" value="<?php echo esc_attr( $d['from'] ); ?>"></label>
					<label><?php esc_html_e( 'To', 'doctorx-hardening' ); ?> <input type="date" name="to" value="<?php echo esc_attr( $d['until'] ); ?>"></label>
					<button class="button"><?php esc_html_e( 'Show', 'doctorx-hardening' ); ?></button>
				<?php endif; ?>
				<noscript><button class="button"><?php esc_html_e( 'Show', 'doctorx-hardening' ); ?></button></noscript>
			</form>

			<div class="drx-i-tiles" id="drx-i-quick">
				<div class="drx-i-tile"><b><?php echo esc_html( number_format_i18n( $d['quick'][1] ) ); ?></b><span><?php esc_html_e( 'events today', 'doctorx-hardening' ); ?></span></div>
				<div class="drx-i-tile"><b><?php echo esc_html( number_format_i18n( $d['quick'][7] ) ); ?></b><span><?php esc_html_e( 'in the last 7 days', 'doctorx-hardening' ); ?></span></div>
				<div class="drx-i-tile"><b><?php echo esc_html( number_format_i18n( $d['quick'][30] ) ); ?></b><span><?php esc_html_e( 'in the last 30 days', 'doctorx-hardening' ); ?></span></div>
				<div class="drx-i-tile" id="drx-i-total"><b><?php echo esc_html( number_format_i18n( $d['total'] ) ); ?></b><span><?php esc_html_e( 'events in the period', 'doctorx-hardening' ); ?></span></div>
				<div class="drx-i-tile"><b><?php echo esc_html( number_format_i18n( $d['people'] ) ); ?></b><span><?php esc_html_e( 'people did something', 'doctorx-hardening' ); ?></span></div>
				<div class="drx-i-tile" id="drx-i-signins"><b><?php echo esc_html( number_format_i18n( $d['signins']['good'] ) . ' / ' . number_format_i18n( $fails ) ); ?></b><span><?php esc_html_e( 'sign-ins: good / failed', 'doctorx-hardening' ); ?></span></div>
			</div>

			<div class="drx-i-card">
				<h2><?php esc_html_e( 'Events a day', 'doctorx-hardening' ); ?></h2>
				<?php echo self::svg_bars( wp_list_pluck( $d['daily'], 0 ), __( 'Events a day', 'doctorx-hardening' ), 'drx-i-chart-events' ); // phpcs:ignore WordPress.Security.EscapeOutput -- built and escaped in svg_bars(). ?>
				<h2><?php esc_html_e( 'Failed sign-ins a day', 'doctorx-hardening' ); ?></h2>
				<?php echo self::svg_bars( wp_list_pluck( $d['daily'], 1 ), __( 'Failed sign-ins a day', 'doctorx-hardening' ), 'drx-i-chart-fails' ); // phpcs:ignore WordPress.Security.EscapeOutput ?>
				<details><summary><?php esc_html_e( 'The numbers, day by day', 'doctorx-hardening' ); ?></summary>
					<table class="widefat striped" id="drx-i-daily"><thead><tr><th><?php esc_html_e( 'Day', 'doctorx-hardening' ); ?></th><th><?php esc_html_e( 'Events', 'doctorx-hardening' ); ?></th><th><?php esc_html_e( 'Failed sign-ins', 'doctorx-hardening' ); ?></th></tr></thead><tbody>
					<?php foreach ( array_reverse( $d['daily'], true ) as $day => $v ) : ?>
						<tr><td><?php echo esc_html( $day ); ?></td><td><?php echo esc_html( number_format_i18n( $v[0] ) ); ?></td><td><?php echo esc_html( number_format_i18n( $v[1] ) ); ?></td></tr>
					<?php endforeach; ?>
					</tbody></table>
				</details>
			</div>

			<?php if ( $d['hours'] ) : ?>
				<div class="drx-i-card" id="drx-i-busy">
					<h2><?php esc_html_e( 'Busy hours', 'doctorx-hardening' ); ?></h2>
					<?php
					$hl = array();
					foreach ( $d['hours'] as $h => $v ) {
						$hl[ sprintf( '%02d:00', $h ) ] = $v;
					}
					echo self::svg_bars( $hl, __( 'Events by hour of the day', 'doctorx-hardening' ), 'drx-i-chart-hours' ); // phpcs:ignore WordPress.Security.EscapeOutput -- built and escaped in svg_bars().
					?>
					<h2><?php esc_html_e( 'Busy days of the week', 'doctorx-hardening' ); ?></h2>
					<table class="widefat striped" id="drx-i-weekdays"><tbody>
						<?php foreach ( $d['weekdays'] as $wd => $v ) : ?>
							<tr><td><?php echo esc_html( $GLOBALS['wp_locale']->get_weekday( $wd ) ); ?></td><td><?php echo esc_html( number_format_i18n( $v ) ); ?></td></tr>
						<?php endforeach; ?>
					</tbody></table>
				</div>
			<?php endif; ?>
			<?php if ( ! empty( DoctorX_Hardening_Activity::settings()['geo_map'] ) && DoctorX_Hardening_Activity::can_see_ips() ) : ?>
				<div class="drx-i-card" id="drx-i-map">
					<h2><?php esc_html_e( 'Where sign-ins came from', 'doctorx-hardening' ); ?></h2>
					<?php
					// The period's own first and last moments (the website's own days), for the drawn map and Google's alike.
					$p_from = $d['from'] ? ( new DateTimeImmutable( $d['from'] . ' 00:00:00', wp_timezone() ) )->getTimestamp() : 0;
					$p_to   = $d['until'] ? ( new DateTimeImmutable( $d['until'] . ' 00:00:00', wp_timezone() ) )->modify( '+1 day' )->getTimestamp() : 0;
					$places = DoctorX_Hardening_Activity_Geo::places( gmdate( 'Y-m-d H:i:s', $p_from ), $p_to ? gmdate( 'Y-m-d H:i:s', $p_to ) : '' );
					if ( 'kept' === DoctorX_Hardening_Activity_Vault::state( 'geo:google_maps' ) && current_user_can( 'manage_options' ) && DoctorX_Hardening_Activity_Forward::may_send() ) {
						echo '<img alt="' . esc_attr__( 'Map of where sign-ins came from', 'doctorx-hardening' ) . '" width="640" height="320" style="max-width:100%;height:auto" src="' . esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=drxh_activity_map&days=' . ( $d['from'] ? max( 1, (int) ceil( ( time() - $p_from ) / DAY_IN_SECONDS ) ) : 3650 ) . '&from=' . $p_from . '&to=' . $p_to ), 'drxh_activity_map' ) ) . '">';
					}
					echo DoctorX_Hardening_Activity_Geo::svg( $places ); // phpcs:ignore WordPress.Security.EscapeOutput -- escaped in svg().
					?>
					<p class="description"><?php esc_html_e( 'Red: mostly failed sign-ins. Blue: mostly good ones. Only addresses whose place is known on this server are shown.', 'doctorx-hardening' ); ?></p>
					<table class="widefat striped"><tbody>
						<?php foreach ( array_slice( $places, 0, 20 ) as $p ) : ?>
							<tr><td><?php echo esc_html( $p['label'] ); ?></td><td><?php echo esc_html( number_format_i18n( $p['n'] ) ); ?></td><td><?php /* translators: %s: number */ echo esc_html( sprintf( __( '%s failed', 'doctorx-hardening' ), number_format_i18n( $p['failed'] ) ) ); ?></td></tr>
						<?php endforeach; ?>
						<?php if ( ! $places ) : ?><tr><td><?php esc_html_e( 'No place is known yet.', 'doctorx-hardening' ); ?></td></tr><?php endif; ?>
					</tbody></table>
				</div>
			<?php endif; ?>

			<div class="drx-i-card">
				<h2><?php esc_html_e( 'Calendar', 'doctorx-hardening' ); ?></h2>
				<div class="drx-i-cal" id="drx-i-calendar">
					<?php
					$week_start = (int) get_option( 'start_of_week', 0 );
					$days_shown = array_slice( $d['daily'], -63, null, true );
					$cal_max    = 1;
					foreach ( $days_shown as $v ) {
						$cal_max = max( $cal_max, $v[0] );
					}
					foreach ( array( 0, 1, 2, 3, 4, 5, 6 ) as $i ) {
						$wd = ( $week_start + $i ) % 7;
						echo '<div style="font-weight:600">' . esc_html( mb_substr( $GLOBALS['wp_locale']->get_weekday( $wd ), 0, 2 ) ) . '</div>';
					}
					if ( $days_shown ) {
						$first = (int) gmdate( 'w', strtotime( array_key_first( $days_shown ) . ' 12:00:00' ) );
						for ( $i = 0; $i < ( $first - $week_start + 7 ) % 7; $i++ ) {
							echo '<div></div>';
						}
					}
					foreach ( $days_shown as $day => $v ) {
						// One hue, lighter to darker with the number of events (four steps); the number itself is on hover.
						$step = 0 === $v[0] ? 0 : (int) ceil( 4 * $v[0] / $cal_max );
						$bg   = array( '#f0f0f1', '#c5d9ed', '#8ab4dc', '#4f8dc6', '#2271b1' );
						echo '<div title="' . esc_attr( $day . ': ' . number_format_i18n( $v[0] ) ) . '" style="background:' . esc_attr( $bg[ $step ] ) . ';' . ( $step >= 3 ? 'color:#fff' : '' ) . '">' . esc_html( (string) (int) substr( $day, 8 ) ) . '</div>';
					}
					?>
				</div>
			</div>

			<div class="drx-i-card" id="drx-i-kinds">
				<h2><?php esc_html_e( 'Events by kind', 'doctorx-hardening' ); ?></h2>
				<?php foreach ( $d['kinds'] as $k ) : ?>
					<div class="drx-i-bar"><span><?php echo esc_html( DoctorX_Hardening_Activity::logger_name( $k->logger ) ); ?></span><i style="width:<?php echo esc_attr( (string) max( 0.5, round( 400 * $k->n / $max_k ) ) ); ?>px"></i><span><?php echo esc_html( number_format_i18n( (int) $k->n ) ); ?></span></div>
				<?php endforeach; ?>
			</div>

			<div class="drx-i-card" id="drx-i-signin-card">
				<h2><?php esc_html_e( 'Sign-ins', 'doctorx-hardening' ); ?></h2>
				<table class="widefat striped"><tbody>
					<tr><td><?php esc_html_e( 'Good sign-ins', 'doctorx-hardening' ); ?></td><td><?php echo esc_html( number_format_i18n( $d['signins']['good'] ) ); ?></td></tr>
					<tr><td><?php esc_html_e( 'Wrong password for a real account', 'doctorx-hardening' ); ?></td><td><?php echo esc_html( number_format_i18n( $d['signins']['wrong'] ) ); ?></td></tr>
					<tr><td><?php esc_html_e( 'A name nobody has', 'doctorx-hardening' ); ?></td><td><?php echo esc_html( number_format_i18n( $d['signins']['unknown'] ) ); ?></td></tr>
					<tr><td><?php esc_html_e( 'A wrong two-step code', 'doctorx-hardening' ); ?></td><td><?php echo esc_html( number_format_i18n( $d['signins']['code'] ) ); ?></td></tr>
					<tr><td><?php esc_html_e( 'Failed sign-ins through XML-RPC', 'doctorx-hardening' ); ?></td><td><?php echo esc_html( number_format_i18n( $d['xmlrpc'] ) ); ?></td></tr>
				</tbody></table>
				<?php if ( DoctorX_Hardening_Activity::can_see_ips() && $d['addrs'] ) : ?>
					<h3><?php esc_html_e( 'Addresses with the most failed sign-ins', 'doctorx-hardening' ); ?></h3>
					<table class="widefat striped" id="drx-i-addrs"><tbody>
						<?php foreach ( $d['addrs'] as $a ) : ?>
							<tr><td><a href="<?php echo esc_url( DoctorX_Hardening_Activity_Admin::url( array( 'ip' => $a->ip ) ) ); ?>"><?php echo esc_html( $a->ip ); ?></a></td><td><?php echo esc_html( number_format_i18n( (int) $a->n ) ); ?></td></tr>
						<?php endforeach; ?>
					</tbody></table>
				<?php endif; ?>
			</div>

			<div class="drx-i-card drx-i-boxes" id="drx-i-boxes">
				<?php foreach ( $d['boxes'] as $title => $rows ) : ?>
					<table class="widefat striped"><thead><tr><th colspan="2"><?php echo esc_html( $title ); ?></th></tr></thead><tbody>
						<?php foreach ( $rows as $label => $num ) : ?>
							<tr><td><?php echo esc_html( $label ); ?></td><td><?php echo esc_html( number_format_i18n( $num ) ); ?></td></tr>
						<?php endforeach; ?>
					</tbody></table>
				<?php endforeach; ?>
			</div>

			<div class="drx-i-card" id="drx-i-people">
				<h2><?php esc_html_e( 'Most active people', 'doctorx-hardening' ); ?></h2>
				<table class="widefat striped"><tbody>
					<?php foreach ( $d['top'] as $t ) : ?>
						<?php $u = get_userdata( (int) $t->user_id ); ?>
						<tr><td><?php echo get_avatar( (int) $t->user_id, 24 ); ?> <a href="<?php echo esc_url( DoctorX_Hardening_Activity_Admin::url( array( 'user' => (string) (int) $t->user_id ) ) ); ?>"><?php echo esc_html( $u ? $u->display_name : (string) $t->login ); ?></a></td><td><?php echo esc_html( number_format_i18n( (int) $t->n ) ); ?></td></tr>
					<?php endforeach; ?>
					<?php if ( ! $d['top'] ) : ?><tr><td><?php esc_html_e( 'Nobody signed in did anything in this period.', 'doctorx-hardening' ); ?></td></tr><?php endif; ?>
				</tbody></table>
			</div>

			<div class="drx-i-card" id="drx-i-posts">
				<h2><?php esc_html_e( 'Posts and pages with the most events', 'doctorx-hardening' ); ?></h2>
				<p class="description"><?php esc_html_e( 'Created, updated, trashed, restored or deleted.', 'doctorx-hardening' ); ?></p>
				<table class="widefat striped"><tbody>
					<?php foreach ( $d['posts'] as $p ) : ?>
						<tr><td><a href="<?php echo esc_url( DoctorX_Hardening_Activity_Admin::url( array( 'object_id' => (int) $p->object_id ) ) ); ?>"><?php echo esc_html( '' !== (string) $p->name ? $p->name : '#' . $p->object_id ); ?></a> <span class="description">(<?php echo esc_html( $p->type ); ?>)</span></td><td><?php echo esc_html( number_format_i18n( (int) $p->n ) ); ?></td></tr>
					<?php endforeach; ?>
				</tbody></table>
			</div>

			<?php $now = self::signed_in(); ?>
			<?php if ( current_user_can( 'list_users' ) ) : ?>
				<div class="drx-i-card" id="drx-i-online">
					<h2><?php esc_html_e( 'Signed in right now', 'doctorx-hardening' ); ?></h2>
					<table class="widefat striped"><tbody>
						<?php foreach ( $now as $s ) : ?>
							<tr><td><?php echo esc_html( $s['name'] ); ?></td>
								<td><?php /* translators: %s: date and time */ echo esc_html( sprintf( __( 'Signed in: %s', 'doctorx-hardening' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $s['login'] ) ) ); ?></td>
								<td><?php /* translators: %s: date and time */ echo esc_html( sprintf( __( 'Until: %s', 'doctorx-hardening' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $s['expiry'] ) ) ); ?></td>
								<td><?php echo esc_html( $s['ip'] ); ?></td></tr>
						<?php endforeach; ?>
						<?php if ( ! $now ) : ?><tr><td><?php esc_html_e( 'Nobody is signed in.', 'doctorx-hardening' ); ?></td></tr><?php endif; ?>
					</tbody></table>
				</div>
			<?php endif; ?>
		</div>
		<?php
	}
}
