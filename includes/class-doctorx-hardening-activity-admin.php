<?php
/**
 * The activity record's screens: the record itself (filters, paging, details, download as CSV or JSON), a
 * dashboard widget, a link in the admin bar, and its settings on Settings → Hardening.
 *
 * The settings section is always there (it holds the switch). Everything else is hooked only while the record
 * is on (DoctorX_Hardening_Activity::init()).
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Activity_Admin {

	const SLUG = 'drxh-activity';

	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_page_access_denied', array( __CLASS__, 'old_address' ) );
		add_action( 'wp_dashboard_setup', array( __CLASS__, 'dashboard' ) );
		add_action( 'admin_bar_menu', array( __CLASS__, 'admin_bar' ), 80 );
		add_action( 'admin_post_drxh_activity_export', array( __CLASS__, 'export' ) );
		add_action( 'admin_post_drxh_activity_clear', array( __CLASS__, 'clear' ) );
		add_action( 'admin_post_drxh_activity_rss_secret', array( __CLASS__, 'new_secret' ) );
		add_action( 'admin_post_drxh_activity_import', array( __CLASS__, 'import' ) );
		add_action( 'admin_post_drxh_activity_react', array( __CLASS__, 'react' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'assets' ) );
		add_filter( 'post_row_actions', array( __CLASS__, 'row_action' ), 10, 2 );
		add_filter( 'page_row_actions', array( __CLASS__, 'row_action' ), 10, 2 );
		DoctorX_Hardening_Activity_More::init();
	}

	/** The stylesheet and small script of the record's screens (the record, History insights, more settings), only on those screens. */
	public static function assets() {
		// Which screen is open, as WordPress itself resolved it (wp-admin/admin.php sets $plugin_page).
		$page = isset( $GLOBALS['plugin_page'] ) && is_string( $GLOBALS['plugin_page'] ) ? sanitize_key( $GLOBALS['plugin_page'] ) : '';
		if ( in_array( $page, array( self::SLUG, DoctorX_Hardening_Activity_Insights::SLUG, DoctorX_Hardening_Activity_More::SLUG ), true ) ) {
			wp_enqueue_style( 'drxh-activity-admin', plugins_url( 'assets/activity-admin.css', DOCTORX_HARDENING_DIR . 'doctorx-hardening.php' ), array(), DOCTORX_HARDENING_VERSION );
			wp_enqueue_script( 'drxh-activity-admin', plugins_url( 'assets/activity-admin.js', DOCTORX_HARDENING_DIR . 'doctorx-hardening.php' ), array(), DOCTORX_HARDENING_VERSION, true );
		}
	}

	/**
	 * Where the record's menu entry is: 'tools' (under Tools, the default), 'dashboard', 'bottom' (its own, near the
	 * bottom) or 'none'. Its own menu near the top (before 0.6.7) is under Tools now.
	 *
	 * @return string
	 */
	public static function place() {
		$place = (string) DoctorX_Hardening_Activity::settings()['menu'];
		return in_array( $place, array( 'tools', 'dashboard', 'bottom', 'none' ), true ) ? $place : 'tools';
	}

	/** @return string The admin file of the record's two other screens (History insights, More settings). */
	public static function sub_base() {
		return 'bottom' === self::place() ? 'admin.php' : 'options.php';
	}

	/** @return string The record's address. */
	public static function url( $args = array() ) {
		$place = self::place();
		$base  = 'dashboard' === $place ? 'index.php' : ( 'none' === $place ? 'options.php' : ( 'bottom' === $place ? 'admin.php' : 'tools.php' ) );
		return add_query_arg( array_merge( array( 'page' => self::SLUG ), $args ), admin_url( $base ) );
	}

	public static function menu() {
		$cap   = DoctorX_Hardening_Activity::view_cap();
		$title = __( 'Activity record', 'doctorx-hardening' );
		$place = self::place();
		if ( 'none' === $place ) {
			// 0.5.0: no menu entry (Simple History's "show as a page" off); the screen is still reached from the dashboard box.
			add_submenu_page( 'options.php', $title, $title, $cap, self::SLUG, array( __CLASS__, 'render' ) );
		} elseif ( 'bottom' === $place ) {
			add_menu_page( $title, __( 'Activity', 'doctorx-hardening' ), $cap, self::SLUG, array( __CLASS__, 'render' ), 'dashicons-backup', 100 );
			add_submenu_page( self::SLUG, $title, __( 'Activity record', 'doctorx-hardening' ), $cap, self::SLUG, array( __CLASS__, 'render' ) );
		} elseif ( 'dashboard' === $place ) {
			add_dashboard_page( $title, __( 'Activity', 'doctorx-hardening' ), $cap, self::SLUG, array( __CLASS__, 'render' ) );
		} else {
			add_management_page( $title, __( 'Activity', 'doctorx-hardening' ), $cap, self::SLUG, array( __CLASS__, 'render' ) );
		}
		// History insights: under the record's own menu, or (record under Tools or Dashboard) reached from its screen.
		add_submenu_page( 'bottom' === $place ? self::SLUG : 'options.php', __( 'History insights', 'doctorx-hardening' ), __( 'Insights', 'doctorx-hardening' ), $cap, DoctorX_Hardening_Activity_Insights::SLUG, array( 'DoctorX_Hardening_Activity_Insights', 'render' ) );
		// 0.5.0: the screen that switches on everything new (administrators).
		if ( current_user_can( $cap ) ) { // Stealth mode hides it too.
			add_submenu_page( 'bottom' === $place ? self::SLUG : 'options.php', __( 'Activity record: more settings', 'doctorx-hardening' ), __( 'More settings', 'doctorx-hardening' ), 'manage_options', DoctorX_Hardening_Activity_More::SLUG, array( 'DoctorX_Hardening_Activity_More', 'render' ) );
		}
	}

	/**
	 * An address of the record's screens from before 0.6.7 (admin.php?page=drx-activity, its own menu near the top),
	 * or one under another menu than the chosen one, opens the screen where it is now, with the same filters. Runs
	 * where WordPress would answer "not allowed" (admin_page_access_denied).
	 */
	public static function old_address() {
		global $pagenow;
		// Which screen and filters an old address asks for: each is sanitized as it is read, nothing is saved or changed,
		// the person is only sent on to the screen's address of today (where its own permission check runs). No form, so no nonce.
		// phpcs:disable WordPress.Security.NonceVerification.Recommended
		$page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
		$map  = array(
			'drx-activity'                             => self::SLUG,
			self::SLUG                                 => self::SLUG,
			'drx-activity-insights'                    => DoctorX_Hardening_Activity_Insights::SLUG,
			DoctorX_Hardening_Activity_Insights::SLUG  => DoctorX_Hardening_Activity_Insights::SLUG,
			'drx-activity-more'                        => DoctorX_Hardening_Activity_More::SLUG,
			DoctorX_Hardening_Activity_More::SLUG      => DoctorX_Hardening_Activity_More::SLUG,
		);
		if ( ! isset( $map[ $page ] ) ) {
			return;
		}
		$args = array();
		// The screens' own address parts only (the record's filters and page, the insights' period): nothing else is read.
		foreach ( array( 'from', 'to', 'level', 'logger', 'user', 'initiator', 'search', 'ip', 'object_id', 'object_type', 'via', 'preset', 'message_key', 'subnet', 'exclude_search', 'exclude_level', 'exclude_initiator', 'exclude_logger', 'paged', 'range' ) as $k ) {
			if ( isset( $_GET[ $k ] ) && is_scalar( $_GET[ $k ] ) ) {
				$args[ $k ] = sanitize_text_field( wp_unslash( $_GET[ $k ] ) );
			}
		}
		// phpcs:enable
		$slug = $map[ $page ];
		if ( self::SLUG === $slug ) {
			$to = self::url( $args );
		} elseif ( DoctorX_Hardening_Activity_Insights::SLUG === $slug ) {
			$to = DoctorX_Hardening_Activity_Insights::url( $args );
		} else {
			$to = DoctorX_Hardening_Activity_More::url( $args );
		}
		if ( $slug === $page && basename( (string) wp_parse_url( $to, PHP_URL_PATH ) ) === $pagenow ) {
			return; // Already the screen's own address: WordPress's "not allowed" is the answer.
		}
		wp_safe_redirect( $to );
		exit;
	}

	/* ------------------------------------------------------------------ the record */

	/** @return array The filters asked for in the address. */
	private static function filters() {
		// The list's filters in the address (a link or the filter form, sent with GET): they only choose which events
		// this person, already allowed to read the record, sees. Each is sanitized as it is read. Nothing is changed.
		// phpcs:disable WordPress.Security.NonceVerification.Recommended
		$f = array();
		foreach ( array( 'from', 'to', 'level', 'logger', 'user', 'initiator', 'search', 'ip', 'object_id', 'object_type', 'via' ) as $k ) {
			$v = isset( $_GET[ $k ] ) && is_scalar( $_GET[ $k ] ) ? sanitize_text_field( wp_unslash( $_GET[ $k ] ) ) : '';
			if ( '' !== $v ) {
				$f[ $k ] = $v;
			}
		}
		// 0.5.0 (richer screen): date presets, message type, address range, "leave out" filters.
		if ( ! empty( DoctorX_Hardening_Activity::settings()['richer'] ) ) {
			foreach ( array( 'preset', 'message_key', 'subnet', 'exclude_search', 'exclude_level', 'exclude_initiator', 'exclude_logger' ) as $k ) {
				$v = isset( $_GET[ $k ] ) && is_scalar( $_GET[ $k ] ) ? sanitize_text_field( wp_unslash( $_GET[ $k ] ) ) : '';
				if ( '' !== $v ) {
					$f[ $k ] = $v;
				}
			}
			if ( ! empty( $f['preset'] ) && ctype_digit( (string) $f['preset'] ) && empty( $f['from'] ) ) {
				$f['from'] = ( new DateTimeImmutable( 'today', wp_timezone() ) )->modify( '-' . ( max( 1, (int) $f['preset'] ) - 1 ) . ' days' )->format( 'Y-m-d' );
			}
		} elseif ( isset( $_GET['subnet'] ) && is_scalar( $_GET['subnet'] ) && '' !== sanitize_text_field( wp_unslash( $_GET['subnet'] ) ) ) {
			$f['subnet'] = sanitize_text_field( wp_unslash( $_GET['subnet'] ) ); // The "/24 range" link of an address's box.
		}
		$f['page'] = isset( $_GET['paged'] ) ? max( 1, absint( $_GET['paged'] ) ) : 1;
		// phpcs:enable
		if ( ! DoctorX_Hardening_Activity::can_see_ips() ) {
			unset( $f['ip'], $f['subnet'] );
		}
		return $f;
	}

	public static function render() {
		global $wpdb;
		if ( ! current_user_can( DoctorX_Hardening_Activity::view_cap() ) ) {
			wp_die( esc_html__( 'You do not have permission to see this page.', 'doctorx-hardening' ) );
		}
		$f             = self::filters();
		$per           = (int) DoctorX_Hardening_Activity::settings()['per_page'];
		$res           = DoctorX_Hardening_Activity::query( $f + array( 'per_page' => $per ) );
		$pages         = max( 1, (int) ceil( $res['total'] / $per ) );
		$loggers       = DoctorX_Hardening_Activity::readable_loggers();
		$present       = $wpdb->get_col( $wpdb->prepare( 'SELECT DISTINCT logger FROM %i', DoctorX_Hardening_Activity::table() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$logins        = self::logins( $loggers );
		?>
		<div class="wrap" id="drx-activity">
			<h1><?php esc_html_e( 'Activity record', 'doctorx-hardening' ); ?></h1>
			<p class="description"><?php esc_html_e( 'Who did what on this website, and when. Times are in the website\'s own time zone.', 'doctorx-hardening' ); ?></p>
			<form method="get" class="drx-a-filters" action="<?php echo esc_url( strtok( self::url(), '?' ) ); ?>">
				<input type="hidden" name="page" value="<?php echo esc_attr( self::SLUG ); ?>">
				<label><?php esc_html_e( 'From', 'doctorx-hardening' ); ?><input type="date" name="from" value="<?php echo esc_attr( isset( $f['from'] ) ? $f['from'] : '' ); ?>"></label>
				<label><?php esc_html_e( 'To', 'doctorx-hardening' ); ?><input type="date" name="to" value="<?php echo esc_attr( isset( $f['to'] ) ? $f['to'] : '' ); ?>"></label>
				<label><?php esc_html_e( 'Level', 'doctorx-hardening' ); ?><select name="level"><option value=""><?php esc_html_e( 'All', 'doctorx-hardening' ); ?></option>
					<?php foreach ( DoctorX_Hardening_Activity::levels() as $k => $v ) : ?>
						<option value="<?php echo esc_attr( $k ); ?>" <?php selected( isset( $f['level'] ) ? $f['level'] : '', $k ); ?>><?php echo esc_html( $v ); ?></option>
					<?php endforeach; ?>
				</select></label>
				<label><?php esc_html_e( 'Kind', 'doctorx-hardening' ); ?><select name="logger"><option value=""><?php esc_html_e( 'All', 'doctorx-hardening' ); ?></option>
					<?php
					$kinds = array();
					foreach ( array_unique( array_merge( (array) $present, array( 'SimpleUserLogger', 'SimplePostLogger', 'SimpleMediaLogger', 'SimplePluginLogger' ) ) ) as $lg ) {
						if ( true === $loggers || in_array( $lg, (array) $loggers, true ) ) {
							$kinds[ $lg ] = DoctorX_Hardening_Activity::logger_name( $lg );
						}
					}
					asort( $kinds );
					foreach ( $kinds as $k => $v ) :
						?>
						<option value="<?php echo esc_attr( $k ); ?>" <?php selected( isset( $f['logger'] ) ? $f['logger'] : '', $k ); ?>><?php echo esc_html( $v ); ?></option>
					<?php endforeach; ?>
				</select></label>
				<label><?php esc_html_e( 'Done by', 'doctorx-hardening' ); ?><select name="initiator"><option value=""><?php esc_html_e( 'Anybody', 'doctorx-hardening' ); ?></option>
					<?php foreach ( DoctorX_Hardening_Activity::initiators() as $k => $v ) : ?>
						<option value="<?php echo esc_attr( $k ); ?>" <?php selected( isset( $f['initiator'] ) ? $f['initiator'] : '', $k ); ?>><?php echo esc_html( $v ); ?></option>
					<?php endforeach; ?>
				</select></label>
				<label><?php esc_html_e( 'User', 'doctorx-hardening' ); ?><input type="text" name="user" list="drx-a-users" size="12" value="<?php echo esc_attr( isset( $f['user'] ) ? $f['user'] : '' ); ?>">
					<datalist id="drx-a-users"><?php foreach ( (array) $logins as $l ) : ?><option value="<?php echo esc_attr( $l ); ?>"></option><?php endforeach; ?></datalist></label>
				<?php if ( DoctorX_Hardening_Activity::can_see_ips() ) : ?>
					<label><?php esc_html_e( 'Address (IP)', 'doctorx-hardening' ); ?><input type="text" name="ip" size="14" value="<?php echo esc_attr( isset( $f['ip'] ) ? $f['ip'] : '' ); ?>"></label>
				<?php endif; ?>
				<label><?php esc_html_e( 'Search', 'doctorx-hardening' ); ?><input type="search" name="search" value="<?php echo esc_attr( isset( $f['search'] ) ? $f['search'] : '' ); ?>"></label>
				<?php
				if ( ! empty( DoctorX_Hardening_Activity::settings()['richer'] ) ) {
					DoctorX_Hardening_Activity_Tools::extra_filters( $f );
				}
				?>
				<?php if ( ! empty( $f['object_id'] ) ) : ?>
					<input type="hidden" name="object_id" value="<?php echo esc_attr( $f['object_id'] ); ?>">
				<?php endif; ?>
				<button class="button button-primary"><?php esc_html_e( 'Show', 'doctorx-hardening' ); ?></button>
				<a class="button" href="<?php echo esc_url( self::url() ); ?>"><?php esc_html_e( 'Clear filters', 'doctorx-hardening' ); ?></a>
			</form>
			<p><a class="button" href="<?php echo esc_url( DoctorX_Hardening_Activity_Insights::url() ); ?>"><?php esc_html_e( 'History insights', 'doctorx-hardening' ); ?></a>
			<?php if ( current_user_can( 'manage_options' ) ) : ?>
				<a class="button" href="<?php echo esc_url( DoctorX_Hardening_Activity_More::url() ); ?>"><?php esc_html_e( 'More settings', 'doctorx-hardening' ); ?></a>
			<?php endif; ?></p>
			<?php
			DoctorX_Hardening_Activity_Tools::before_list( $f, $res );
			$pinned = 1 === (int) $f['page'] ? DoctorX_Hardening_Activity::query( array( 'sticky' => 1, 'per_page' => 50 ) ) : array( 'rows' => array() );
			if ( $pinned['rows'] ) :
				?>
				<h2><?php esc_html_e( 'Pinned to the top', 'doctorx-hardening' ); ?></h2>
				<table class="widefat striped" id="drx-a-pinned"><tbody>
					<?php
					foreach ( $pinned['rows'] as $prow ) {
						self::row( $prow );
					}
					?>
				</tbody></table>
			<?php endif; ?>
			<p>
				<?php
				/* translators: %s: number of events */
				echo esc_html( sprintf( _n( '%s event', '%s events', $res['total'], 'doctorx-hardening' ), number_format_i18n( $res['total'] ) ) );
				$q = $f;
				unset( $q['page'] );
				$formats = array( 'csv' => __( 'Download as CSV', 'doctorx-hardening' ), 'json' => __( 'Download as JSON', 'doctorx-hardening' ) );
				if ( ! empty( DoctorX_Hardening_Activity::settings()['richer'] ) ) {
					// 0.5.0: Simple History's Extended Settings formats (HTML), JSON Lines, and CSV without its header row.
					$formats += array( 'html' => __( 'as HTML', 'doctorx-hardening' ), 'jsonl' => __( 'as JSON Lines', 'doctorx-hardening' ), 'csv0' => __( 'as CSV without a header row', 'doctorx-hardening' ) );
				}
				foreach ( $formats as $fmt => $label ) {
					$link = wp_nonce_url( add_query_arg( array_merge( $q, array( 'action' => 'drxh_activity_export', 'format' => $fmt ) ), admin_url( 'admin-post.php' ) ), 'drxh_activity_export' );
					echo ' &middot; <a href="' . esc_url( $link ) . '">' . esc_html( $label ) . '</a>';
				}
				echo ' <span class="description" id="drx-a-export-max">' . esc_html( $res['total'] > self::EXPORT_MAX ? sprintf( /* translators: %s: number */ __( '(a download holds the newest %s, so narrow the filters for the rest)', 'doctorx-hardening' ), number_format_i18n( self::EXPORT_MAX ) ) : sprintf( /* translators: %s: number */ __( '(up to %s events a download)', 'doctorx-hardening' ), number_format_i18n( self::EXPORT_MAX ) ) ) . '</span>';
				?>
			</p>
			<table class="widefat striped">
				<thead><tr>
					<th style="width:150px"><?php esc_html_e( 'When', 'doctorx-hardening' ); ?></th>
					<th style="width:180px"><?php esc_html_e( 'Who', 'doctorx-hardening' ); ?></th>
					<th><?php esc_html_e( 'What', 'doctorx-hardening' ); ?></th>
					<th style="width:140px"><?php esc_html_e( 'Kind', 'doctorx-hardening' ); ?></th>
					<th style="width:160px"><?php esc_html_e( 'From', 'doctorx-hardening' ); ?></th>
				</tr></thead>
				<tbody>
				<?php
				if ( ! $res['rows'] ) {
					echo '<tr><td colspan="5">' . esc_html__( 'Nothing recorded matches.', 'doctorx-hardening' ) . '</td></tr>';
				}
				// Repeated events side by side (Simple History's "occasions") are shown once, with the others folded under it.
				$groups = array();
				foreach ( $res['rows'] as $row ) {
					$last = count( $groups ) - 1;
					if ( $last >= 0 && '' !== (string) $row->occasions_id && $groups[ $last ][0]->occasions_id === $row->occasions_id ) {
						$groups[ $last ][] = $row;
					} else {
						$groups[] = array( $row );
					}
				}
				foreach ( $groups as $group ) {
					self::row( $group[0], array_slice( $group, 1 ) );
				}
				?>
				</tbody>
			</table>
			<?php
			if ( $pages > 1 ) {
				echo '<div class="tablenav"><div class="tablenav-pages">' . wp_kses_post(
					paginate_links(
						array(
							'base'    => add_query_arg( 'paged', '%#%' ),
							'format'  => '',
							'current' => $f['page'],
							'total'   => $pages,
						)
					)
				) . '</div></div>';
			}
			?>
		</div>
		<?php
	}

	/**
	 * The names offered in the "User" filter: people who appear in events of kinds the reader may read (the first 200
	 * by name), kept for ten minutes (the query reads the whole table).
	 *
	 * @param string[]|true $loggers Readable kinds.
	 * @return string[]
	 */
	private static function logins( $loggers ) {
		global $wpdb;
		$key  = 'drxh_activity_logins_' . md5( wp_json_encode( $loggers ) );
		$have = get_transient( $key );
		if ( is_array( $have ) ) {
			return $have;
		}
		$table = DoctorX_Hardening_Activity::table();
		if ( true === $loggers ) {
			$list = $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT user_login FROM %i WHERE user_login <> '' ORDER BY user_login LIMIT 200", $table ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		} elseif ( $loggers ) {
			$list = $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT user_login FROM %i WHERE user_login <> '' AND logger IN (" . implode( ',', array_fill( 0, count( $loggers ), '%s' ) ) . ') ORDER BY user_login LIMIT 200', array_merge( array( $table ), array_values( $loggers ) ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		} else {
			$list = array();
		}
		$list = array_values( array_filter( array_map( 'strval', (array) $list ), static function ( $l ) {
			return 'null' !== $l;
		} ) );
		sort( $list );
		set_transient( $key, $list, 10 * MINUTE_IN_SECONDS );
		return $list;
	}

	/**
	 * One event in the list.
	 *
	 * @param object   $row    The event.
	 * @param object[] $alike  Events just before it that are the same (shown folded).
	 */
	private static function row( $row, array $alike = array() ) {
		$ips   = DoctorX_Hardening_Activity::can_see_ips();
		$count = (int) $row->count;
		foreach ( $alike as $a ) {
			$count += (int) $a->count;
		}
		$s5  = DoctorX_Hardening_Activity::settings();
		$new = ! empty( $s5['since_visit'] ) && DoctorX_Hardening_Activity_Tools::seen_id() && (int) $row->id > DoctorX_Hardening_Activity_Tools::seen_id();
		echo '<tr id="drx-a-' . (int) $row->id . '"' . ( $new ? ' class="drx-a-new" style="box-shadow:inset 4px 0 0 #2271b1"' : '' ) . '>';
		echo '<td><span title="' . esc_attr( $row->last_at . ' UTC' ) . '">' . esc_html( DoctorX_Hardening_Activity::when( $row->last_at ) ) . '</span>';
		if ( ! empty( $s5['richer'] ) ) {
			echo '<br><small class="drx-a-ago">' . esc_html( DoctorX_Hardening_Activity_Tools::ago( $row->last_at ) ) . '</small>';
		}
		if ( $new ) {
			echo ' <span class="drx-a-new-mark">' . esc_html__( 'new', 'doctorx-hardening' ) . '</span>';
		}
		if ( $count > 1 ) {
			echo '<br><small>' . esc_html( sprintf( /* translators: %s: date and time */ __( 'first: %s', 'doctorx-hardening' ), DoctorX_Hardening_Activity::when( $alike ? end( $alike )->created_at : $row->created_at ) ) ) . '</small>';
		}
		echo '</td>';
		echo '<td>' . esc_html( DoctorX_Hardening_Activity::who( $row ) ) . '</td>';
		echo '<td class="drx-a-what"><span class="drx-a-level drx-a-level-' . esc_attr( $row->level ) . '">' . esc_html( $row->level ) . '</span> ' . esc_html( DoctorX_Hardening_Activity::text( $row ) );
		if ( $count > 1 ) {
			/* translators: %s: how many times */
			echo ' <span class="drx-a-count">' . esc_html( sprintf( __( '× %s', 'doctorx-hardening' ), number_format_i18n( $count ) ) ) . '</span>';
		}
		if ( '' !== (string) $row->names && false !== strpos( (string) $row->names, ',' ) ) {
			echo '<br><small>' . esc_html__( 'Names tried:', 'doctorx-hardening' ) . ' ' . esc_html( str_replace( ',', ', ', (string) $row->names ) ) . '</small>';
		}
		echo '<details><summary>' . esc_html__( 'Details', 'doctorx-hardening' ) . '</summary>';
		self::details( $row, $ips );
		if ( $alike ) {
			/* translators: %d: number of events */
			echo '<details><summary>' . esc_html( sprintf( _n( '%d more event like this', '%d more events like this', count( $alike ), 'doctorx-hardening' ), count( $alike ) ) ) . '</summary><ul>';
			foreach ( $alike as $a ) {
				echo '<li>' . esc_html( DoctorX_Hardening_Activity::when( $a->last_at ) . ' · ' . DoctorX_Hardening_Activity::text( $a ) . ( $ips && '' !== (string) $a->ip ? ' · ' . $a->ip : '' ) ) . '</li>';
			}
			echo '</ul></details>';
		}
		echo '</details>';
		DoctorX_Hardening_Activity_Tools::row_extras( $row );
		self::buttons( $row );
		echo '</td>';
		echo '<td>' . esc_html( DoctorX_Hardening_Activity::logger_name( $row->logger ) ) . '</td>';
		echo '<td>';
		if ( $ips && '' !== (string) $row->ip ) {
			echo '<a href="' . esc_url( self::url( array( 'ip' => $row->ip ) ) ) . '">' . esc_html( $row->ip ) . '</a>';
			if ( '' !== (string) $row->xff ) {
				echo '<br><small>' . esc_html__( 'Forwarded for:', 'doctorx-hardening' ) . ' ' . esc_html( $row->xff ) . '</small>';
			}
			if ( '' !== (string) $s5['geo'] && false === strpos( (string) $row->ip, 'x' ) ) {
				echo '<br><small><a class="drx-a-where" href="' . esc_url( wp_nonce_url( self::url( array( 'ipinfo' => $row->ip ) ), 'drxh_activity_ipinfo' ) ) . '">' . esc_html__( 'Where is this?', 'doctorx-hardening' ) . '</a></small>';
			}
		}
		$via = array(
			'xmlrpc' => 'XML-RPC',
			'rest'   => 'REST API',
			'cli'    => 'WP-CLI',
			'cron'   => __( 'scheduled job', 'doctorx-hardening' ),
			'ajax'   => 'admin-ajax',
		);
		if ( isset( $via[ $row->via ] ) ) {
			echo '<br><small>' . esc_html( sprintf( /* translators: %s: XML-RPC, REST API, ... */ __( 'through %s', 'doctorx-hardening' ), $via[ $row->via ] ) ) . '</small>';
		}
		echo '</td></tr>';
	}

	/**
	 * Reactions (who gave which), and Pin / Unpin for administrators.
	 *
	 * @param object $row The event.
	 */
	private static function buttons( $row ) {
		$on  = ! empty( DoctorX_Hardening_Activity::settings()['reactions'] );
		$pin = current_user_can( 'manage_options' );
		if ( ! $on && ! $pin ) {
			return;
		}
		$ctx = DoctorX_Hardening_Activity::context( $row );
		$r   = isset( $ctx['_reactions'] ) ? ( is_array( $ctx['_reactions'] ) ? $ctx['_reactions'] : json_decode( (string) $ctx['_reactions'], true ) ) : array();
		$r   = is_array( $r ) ? $r : array();
		$me  = get_current_user_id();
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="drx-a-react" style="margin-top:4px">';
		echo '<input type="hidden" name="action" value="drxh_activity_react"><input type="hidden" name="id" value="' . (int) $row->id . '">';
		wp_nonce_field( 'drxh_activity_react_' . (int) $row->id );
		if ( $on ) {
			foreach ( DoctorX_Hardening_Activity::reaction_types() as $type => $emoji ) {
				$ids   = isset( $r[ $type ] ) ? array_map( 'intval', (array) $r[ $type ] ) : array();
				$names = array();
				foreach ( $ids as $uid ) {
					$u       = get_userdata( $uid );
					$names[] = $u ? $u->display_name : __( 'Unknown user', 'doctorx-hardening' );
				}
				$mine = in_array( $me, $ids, true );
				/* translators: 1: emoji, 2: names */
				$title = $ids ? sprintf( __( '%1$s from %2$s', 'doctorx-hardening' ), $emoji, implode( ', ', $names ) ) : __( 'React', 'doctorx-hardening' );
				echo '<button class="button button-small' . ( $mine ? ' button-primary' : '' ) . '" name="react" value="' . esc_attr( ( $mine ? '-' : '+' ) . $type ) . '" title="' . esc_attr( $title ) . '" aria-pressed="' . ( $mine ? 'true' : 'false' ) . '">' . esc_html( $emoji . ( $ids ? ' ' . count( $ids ) : '' ) ) . '</button> ';
				if ( $ids ) {
					echo '<span class="screen-reader-text">' . esc_html( $title ) . '</span>';
				}
			}
		}
		if ( $pin ) {
			echo '<button class="button button-small" name="stick" value="' . ( $row->sticky ? '0' : '1' ) . '">' . esc_html( $row->sticky ? __( 'Unpin', 'doctorx-hardening' ) : __( 'Pin to the top', 'doctorx-hardening' ) ) . '</button>';
		}
		echo '</form>';
	}

	/** A reaction or a pin from the record's screen. */
	public static function react() {
		$id = isset( $_POST['id'] ) ? absint( $_POST['id'] ) : 0; // The nonce names this event: checked on the next line, before anything is used.
		check_admin_referer( 'drxh_activity_react_' . $id );
		if ( ! current_user_can( DoctorX_Hardening_Activity::view_cap() ) ) { // And react() and stick() ask about this event.
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		if ( isset( $_POST['stick'] ) ) {
			DoctorX_Hardening_Activity::stick( $id, '1' === sanitize_key( wp_unslash( $_POST['stick'] ) ) );
		} elseif ( isset( $_POST['react'] ) && is_string( $_POST['react'] ) ) {
			$v = sanitize_text_field( wp_unslash( $_POST['react'] ) );
			DoctorX_Hardening_Activity::react( $id, substr( $v, 1 ), '+' === substr( $v, 0, 1 ) );
		}
		wp_safe_redirect( wp_get_referer() ? wp_get_referer() : self::url() );
		exit;
	}

	/** Every detail kept for an event. */
	private static function details( $row, $ips ) {
		$ctx  = DoctorX_Hardening_Activity::context( $row );
		$cols = array(
			__( 'Event', 'doctorx-hardening' )         => '#' . (int) $row->id . ( $row->sh_id ? ' ' . sprintf( /* translators: %d: id */ __( '(Simple History #%d)', 'doctorx-hardening' ), (int) $row->sh_id ) : '' ),
			__( 'Message key', 'doctorx-hardening' )   => $row->logger . ' / ' . $row->message_key,
			__( 'Initiator', 'doctorx-hardening' )     => $row->initiator,
			__( 'First', 'doctorx-hardening' )         => DoctorX_Hardening_Activity::when( $row->created_at, 'Y-m-d H:i:s T' ),
			__( 'Last', 'doctorx-hardening' )          => DoctorX_Hardening_Activity::when( $row->last_at, 'Y-m-d H:i:s T' ),
			__( 'Times', 'doctorx-hardening' )         => (string) $row->count,
			__( 'Browser', 'doctorx-hardening' )       => (string) $row->ua,
			__( 'Names tried', 'doctorx-hardening' )   => (string) $row->names,
		);
		echo '<table class="drx-a-ctx">';
		foreach ( $cols as $k => $v ) {
			if ( '' !== (string) $v ) {
				echo '<tr><td>' . esc_html( $k ) . '</td><td>' . esc_html( $v ) . '</td></tr>';
			}
		}
		ksort( $ctx );
		foreach ( $ctx as $k => $v ) {
			if ( ! $ips && DoctorX_Hardening_Activity::is_ip_key( $k ) ) {
				continue;
			}
			$v = is_scalar( $v ) || null === $v ? (string) $v : (string) wp_json_encode( $v, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES );
			echo '<tr><td>' . esc_html( (string) $k ) . '</td><td>' . esc_html( mb_substr( $v, 0, 3000 ) ) . '</td></tr>';
		}
		echo '</table>';
	}

	/** Download what the filters show, as CSV or JSON (up to EXPORT_MAX events), written straight to the browser. */
	public static function export() {
		if ( ! current_user_can( DoctorX_Hardening_Activity::view_cap() ) ) {
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'drxh_activity_export' );
		$asked  = isset( $_GET['format'] ) && is_string( $_GET['format'] ) ? sanitize_key( wp_unslash( $_GET['format'] ) ) : '';
		$format = in_array( $asked, array( 'json', 'csv' ), true ) ? $asked : 'csv';
		$f      = self::filters();
		if ( ! empty( DoctorX_Hardening_Activity::settings()['richer'] ) && in_array( $asked, array( 'html', 'jsonl', 'csv0' ), true ) ) {
			$format = $asked;
			if ( 'csv0' === $format ) {
				$format         = 'csv';
				$f['no_header'] = 1;
			}
		}
		$types = array( 'json' => 'application/json', 'csv' => 'text/csv', 'html' => 'text/html', 'jsonl' => 'application/x-ndjson' );
		nocache_headers();
		header( 'Content-Disposition: attachment; filename="activity-' . wp_date( 'Y-m-d-His' ) . '.' . $format . '"' );
		header( 'Content-Type: ' . $types[ $format ] . '; charset=utf-8' );
		header( 'X-Content-Type-Options: nosniff' );
		while ( ob_get_level() > 0 ) {
			ob_end_clean();
		}
		$out = fopen( 'php://output', 'w' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		self::export_body( $f, $format, $out );
		fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		exit;
	}

	/** The most events one download holds (said on the screen, and in the file when it is reached). */
	const EXPORT_MAX = 50000;

	/**
	 * A cell a spreadsheet would run as a formula (= + - @, or a tab or carriage return before one) gets a ' first.
	 *
	 * @param mixed $v Value.
	 * @return mixed
	 */
	public static function csv_safe( $v ) {
		return is_string( $v ) && '' !== $v && false !== strpos( "=+-@\t\r", $v[0] ) ? "'" . $v : $v;
	}

	/**
	 * The download's content: every event the filters show, read 1,000 at a time, up to EXPORT_MAX. When there are more,
	 * the file says so in its last line (CSV) or last item (JSON).
	 *
	 * @param array         $f      Filters.
	 * @param string        $format csv or json.
	 * @param resource|null $to     Write here (the download streams to the browser, so 50,000 events never sit in
	 *                              memory at once); null: return the content as a string.
	 * @return string
	 */
	public static function export_body( array $f, $format, $to = null ) {
		$ips   = DoctorX_Hardening_Activity::can_see_ips();
		$format  = in_array( $format, array( 'json', 'csv', 'html', 'jsonl' ), true ) ? $format : 'csv';
		$json    = 'json' === $format;
		$html    = 'html' === $format;
		$jsonl   = 'jsonl' === $format;
		$fh      = is_resource( $to ) ? $to : fopen( 'php://temp', 'w+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		$head    = array( 'id', 'date', 'last_date', 'time_zone', 'logger', 'level', 'message_key', 'message', 'initiator', 'user_id', 'user_login', 'ip', 'x_forwarded_for', 'user_agent', 'via', 'count', 'names_tried', 'context' );
		$n       = 0;
		$total   = 0;
		$no_head = ! empty( $f['no_header'] );
		unset( $f['no_header'] );
		if ( $json ) {
			fwrite( $fh, "[\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		} elseif ( $html ) {
			$title = sprintf( /* translators: %s: site name */ __( 'Activity record for %s', 'doctorx-hardening' ), get_bloginfo( 'name' ) );
			fwrite( $fh, '<!doctype html><html><head><meta charset="utf-8"><title>' . esc_html( $title ) . '</title></head><body style="font:14px/1.4 system-ui,sans-serif;margin:16px"><h1>' . esc_html( $title ) . '</h1><table border="1" cellpadding="5" style="border-collapse:collapse;width:100%;text-align:left"><thead style="background:#f3f3f3"><tr><th>' . esc_html__( 'When', 'doctorx-hardening' ) . '</th><th>' . esc_html__( 'Who', 'doctorx-hardening' ) . '</th><th>' . esc_html__( 'What', 'doctorx-hardening' ) . '</th><th>' . esc_html__( 'Times', 'doctorx-hardening' ) . '</th><th>' . esc_html__( 'Kind', 'doctorx-hardening' ) . '</th><th>' . esc_html__( 'Level', 'doctorx-hardening' ) . '</th><th>' . esc_html__( 'From', 'doctorx-hardening' ) . '</th></tr></thead><tbody valign="top">' . "\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		} elseif ( ! $jsonl ) {
			fwrite( $fh, "\xEF\xBB\xBF" ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			if ( ! $no_head ) {
				fputcsv( $fh, $head, ',', '"', '\\' );
			}
		}
		for ( $page = 1; $n < self::EXPORT_MAX; $page++ ) {
			$res = DoctorX_Hardening_Activity::query( array_merge( $f, array( 'page' => $page, 'per_page' => 1000, 'count' => 1 === $page ) ) );
			if ( 1 === $page ) {
				$total = (int) $res['total'];
			}
			if ( ! $res['rows'] ) {
				break;
			}
			foreach ( $res['rows'] as $r ) {
				if ( $n >= self::EXPORT_MAX ) {
					break;
				}
				$ctx = DoctorX_Hardening_Activity::context( $r );
				if ( ! $ips ) {
					$ctx = DoctorX_Hardening_Activity::without_ips( $ctx );
				}
				$line = array(
					'id'              => (int) $r->id,
					'date'            => DoctorX_Hardening_Activity::when( $r->created_at, 'Y-m-d H:i:s' ),
					'last_date'       => DoctorX_Hardening_Activity::when( $r->last_at, 'Y-m-d H:i:s' ),
					'time_zone'       => wp_timezone_string(),
					'logger'          => $r->logger,
					'level'           => $r->level,
					'message_key'     => $r->message_key,
					'message'         => DoctorX_Hardening_Activity::text( $r ),
					'initiator'       => $r->initiator,
					'user_id'         => (int) $r->user_id,
					'user_login'      => $r->user_login,
					'ip'              => $ips ? $r->ip : '',
					'x_forwarded_for' => $ips ? $r->xff : '',
					'user_agent'      => $r->ua,
					'via'             => $r->via,
					'count'           => (int) $r->count,
					'names_tried'     => $r->names,
					'context'         => $ctx,
				);
				if ( $json ) {
					fwrite( $fh, ( $n ? ",\n" : '' ) . wp_json_encode( $line, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions
				} elseif ( $jsonl ) {
					fwrite( $fh, wp_json_encode( $line, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR ) . "\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions
				} elseif ( $html ) {
					fwrite( $fh, '<tr><td>' . esc_html( $line['last_date'] ) . '</td><td>' . esc_html( DoctorX_Hardening_Activity::who( $r ) ) . '</td><td>' . esc_html( $line['message'] ) . '</td><td>' . (int) $line['count'] . '</td><td>' . esc_html( DoctorX_Hardening_Activity::logger_name( $r->logger ) ) . '</td><td>' . esc_html( $line['level'] ) . '</td><td>' . esc_html( trim( $line['ip'] . ( '' !== (string) $line['x_forwarded_for'] ? ' (' . $line['x_forwarded_for'] . ')' : '' ) ) ) . '</td></tr>' . "\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions
				} else {
					$line['context'] = wp_json_encode( $line['context'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR );
					fputcsv( $fh, array_map( array( __CLASS__, 'csv_safe' ), $line ), ',', '"', '\\' );
				}
				++$n;
			}
			if ( count( $res['rows'] ) < 1000 ) {
				break;
			}
		}
		if ( $total > $n ) {
			/* translators: 1: events in the file, 2: events the filters show */
			$note = sprintf( __( 'This file holds the newest %1$s of %2$s events: a download holds at most 50,000. Narrow the dates or other filters to download the rest.', 'doctorx-hardening' ), number_format_i18n( $n ), number_format_i18n( $total ) );
			if ( $json ) {
				fwrite( $fh, ( $n ? ",\n" : '' ) . wp_json_encode( array( 'note' => $note, 'events_in_file' => $n, 'events_matching' => $total ) ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			} elseif ( $jsonl ) {
				fwrite( $fh, wp_json_encode( array( 'note' => $note, 'events_in_file' => $n, 'events_matching' => $total ) ) . "\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			} elseif ( $html ) {
				fwrite( $fh, '<tr><td colspan="7">' . esc_html( $note ) . '</td></tr>' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			} else {
				fputcsv( $fh, array( '', '', '', '', '', '', '', $note ), ',', '"', '\\' );
			}
		}
		if ( $json ) {
			fwrite( $fh, "\n]\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		} elseif ( $html ) {
			fwrite( $fh, "</tbody></table></body></html>\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		}
		DoctorX_Hardening_Activity::log( DoctorX_Hardening_Activity::OWN, 'exported_log', 'info', array( 'format' => strtoupper( (string) $format ), 'num_rows' => $n ) );
		if ( is_resource( $to ) ) {
			return '';
		}
		rewind( $fh );
		$body = (string) stream_get_contents( $fh );
		fclose( $fh ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		return $body;
	}

	/** Empty the record (administrators). The clearing itself is the first event of the new record. */
	public static function clear() {
		global $wpdb;
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'drxh_activity_clear' );
		$n = (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM %i', DoctorX_Hardening_Activity::table() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		DoctorX_Hardening_Activity::log( DoctorX_Hardening_Activity::OWN, 'cleared_log', 'notice', array( 'num_rows' => $n ) );
		wp_safe_redirect( DoctorX_Hardening_Admin::url() . '#drx-activity-settings' );
		exit;
	}

	/** A new secret for the feed; the old one stops working at once. */
	public static function new_secret() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'drxh_activity_rss_secret' );
		DoctorX_Hardening_Activity_Extras::new_secret();
		DoctorX_Hardening_Activity::log( DoctorX_Hardening_Activity::OWN, 'regenerated_rss_feed_secret', 'info', array() );
		wp_safe_redirect( DoctorX_Hardening_Admin::url() . '#drx-activity-settings' );
		exit;
	}

	/** Bring in Simple History's events (once; again does nothing twice). */
	public static function import() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'drxh_activity_import' );
		$done = DoctorX_Hardening_Activity_Import::run();
		DoctorX_Hardening_Hold::put_for( get_current_user_id(), 'imported', $done, 10 * MINUTE_IN_SECONDS );
		wp_safe_redirect( DoctorX_Hardening_Admin::url() . '#drx-activity-settings' );
		exit;
	}

	/** "Activity" under a post's or page's name in the lists: its events. */
	public static function row_action( $actions, $post ) {
		if ( $post instanceof WP_Post && current_user_can( DoctorX_Hardening_Activity::view_cap() ) ) {
			$actions['drxh_activity'] = '<a href="' . esc_url( self::url( array( 'object_id' => (int) $post->ID, 'object_type' => $post->post_type ) ) ) . '">' . esc_html__( 'Activity', 'doctorx-hardening' ) . '</a>';
		}
		return $actions;
	}

	/* ------------------------------------------------------------------ dashboard and admin bar */

	public static function dashboard() {
		if ( empty( DoctorX_Hardening_Activity::settings()['dashboard'] ) || ! current_user_can( DoctorX_Hardening_Activity::view_cap() ) ) {
			return;
		}
		wp_add_dashboard_widget( 'drxh_activity_widget', __( 'Activity record', 'doctorx-hardening' ), array( __CLASS__, 'widget' ) );
	}

	public static function widget() {
		$res = DoctorX_Hardening_Activity::query( array( 'per_page' => (int) DoctorX_Hardening_Activity::settings()['per_widget'], 'count' => false ) );
		if ( ! $res['rows'] ) {
			echo '<p>' . esc_html__( 'Nothing recorded yet.', 'doctorx-hardening' ) . '</p>';
		} else {
			echo '<ul id="drx-activity-widget">';
			foreach ( $res['rows'] as $r ) {
				$n = (int) $r->count > 1 ? ' × ' . number_format_i18n( (int) $r->count ) : '';
				echo '<li><strong>' . esc_html( DoctorX_Hardening_Activity::who( $r ) ) . '</strong> ' . esc_html( DoctorX_Hardening_Activity::text( $r ) . $n ) . '<br><small>' . esc_html( DoctorX_Hardening_Activity::when( $r->last_at ) ) . '</small></li>';
			}
			echo '</ul>';
		}
		echo '<p><a class="button" href="' . esc_url( self::url() ) . '">' . esc_html__( 'Show the whole record', 'doctorx-hardening' ) . '</a></p>';
	}

	/**
	 * The admin bar link. On the front of the site it is a link only (no query on a page view); in the
	 * dashboard it also lists the latest five events.
	 *
	 * @param WP_Admin_Bar $bar The bar.
	 */
	public static function admin_bar( $bar ) {
		if ( empty( DoctorX_Hardening_Activity::settings()['admin_bar'] ) || ! current_user_can( DoctorX_Hardening_Activity::view_cap() ) ) {
			return;
		}
		$bar->add_node(
			array(
				'id'     => 'drxh-activity',
				'parent' => 'site-name',
				'title'  => __( 'Activity record', 'doctorx-hardening' ),
				'href'   => self::url(),
			)
		);
		if ( ! is_admin() ) {
			return;
		}
		$res = DoctorX_Hardening_Activity::query( array( 'per_page' => 5, 'count' => false ) );
		foreach ( $res['rows'] as $r ) {
			$bar->add_node(
				array(
					'id'     => 'drx-activity-' . (int) $r->id,
					'parent' => 'drxh-activity',
					'title'  => esc_html( wp_html_excerpt( DoctorX_Hardening_Activity::text( $r ), 70, '…' ) . ( (int) $r->count > 1 ? ' × ' . (int) $r->count : '' ) ),
					'href'   => self::url() . '#drx-a-' . (int) $r->id,
				)
			);
		}
	}

	/* ------------------------------------------------------------------ settings (always shown) */

	/**
	 * While true, sanitize() lets the row through as it is: the product's own code is saving the whole settings
	 * (on admin-post.php the Settings -> Hardening form's cleaner is registered too, and would keep only its fields).
	 *
	 * @var bool
	 */
	public static $own_row = false;

	/** Save the whole settings as they are (the form's cleaner left out). */
	public static function save_own( array $s ) {
		self::$own_row = true;
		try {
			update_option( DoctorX_Hardening_Activity::OPTION, $s, true );
		} finally {
			self::$own_row = false;
		}
	}

	public static function register() {
		register_setting(
			DoctorX_Hardening_Admin::GROUP,
			DoctorX_Hardening_Activity::OPTION,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( __CLASS__, 'sanitize' ),
				'show_in_rest'      => false,
			)
		);
	}

	/**
	 * Keep only known settings.
	 *
	 * @param mixed $in What the form sent.
	 * @return array
	 */
	public static function sanitize( $in ) {
		static $done = array();
		if ( self::$own_row ) {
			return $in; // The whole settings, saved by the product's own code (More, a new feed secret): no form.
		}
		$in  = is_array( $in ) ? $in : array();
		$sig = md5( (string) wp_json_encode( $in ) );
		if ( isset( $done[ $sig ] ) ) {
			return $done[ $sig ]; // WordPress may clean one save twice.
		}
		$now = DoctorX_Hardening_Activity::settings();
		$out = $now;
		foreach ( array( 'on', 'dashboard', 'admin_bar', 'rss', 'report', 'file', 'reactions', 'core_files' ) as $k ) {
			$out[ $k ] = empty( $in[ $k ] ) ? 0 : 1;
		}
		$out['keep_days']  = isset( $in['keep_days'] ) ? max( 0, min( 3650, (int) $in['keep_days'] ) ) : $now['keep_days'];
		$out['per_page']   = isset( $in['per_page'] ) ? max( 5, min( 200, (int) $in['per_page'] ) ) : $now['per_page'];
		$out['per_widget'] = isset( $in['per_widget'] ) ? max( 1, min( 50, (int) $in['per_widget'] ) ) : $now['per_widget'];
		$out['ip']         = isset( $in['ip'] ) && 'full' === $in['ip'] ? 'full' : 'masked';
		$out['viewers']    = isset( $in['viewers'] ) && 'admins' === $in['viewers'] ? 'admins' : 'by_kind';
		$out['menu']       = isset( $in['menu'] ) && in_array( $in['menu'], array( 'tools', 'dashboard', 'bottom', 'none' ), true ) ? $in['menu'] : 'tools';
		$to                = array();
		foreach ( preg_split( '/[\s,;]+/', isset( $in['report_to'] ) && is_string( $in['report_to'] ) ? $in['report_to'] : '' ) as $e ) {
			$e = sanitize_email( $e );
			if ( is_email( $e ) ) {
				$to[] = $e;
			}
		}
		$out['report_to'] = implode( ', ', array_unique( $to ) );
		if ( $out['rss'] && '' === (string) $out['rss_secret'] ) {
			$out['rss_secret'] = DoctorX_Hardening_Activity_Extras::make_secret();
		}
		if ( $out['on'] ) {
			// Switched on (or kept on): the table is made now, before the first event.
			if ( (int) get_option( DoctorX_Hardening_Activity::DB_OPTION, 0 ) < DoctorX_Hardening_Activity::DB_VERSION ) {
				DoctorX_Hardening_Activity::install();
			}
			if ( $now['on'] && $out !== $now ) {
				$changed = array();
				foreach ( $out as $k => $v ) {
					if ( 'rss_secret' !== $k && ( is_array( $v ) || is_array( $now[ $k ] ) ? wp_json_encode( $v ) !== wp_json_encode( $now[ $k ] ) : (string) $v !== (string) $now[ $k ] ) ) {
						$changed[ $k ] = array( 'old' => $now[ $k ], 'new' => $v );
					}
				}
				if ( $changed ) {
					DoctorX_Hardening_Activity::log( DoctorX_Hardening_Activity::OWN, 'modified_settings', 'info', array( 'changes' => $changed ) );
				}
			}
		} else {
			wp_clear_scheduled_hook( DoctorX_Hardening_Activity::PURGE_HOOK );
			wp_clear_scheduled_hook( DoctorX_Hardening_Activity::MORE_HOOK );
		}
		$done[ $sig ]                    = $out;
		$done[ md5( (string) wp_json_encode( $out ) ) ] = $out; // The second pass gets what the first one returned.
		return $out;
	}

	/** The section on Settings → Hardening, inside its form. */
	public static function settings_section() {
		$s    = DoctorX_Hardening_Activity::settings();
		$name = DoctorX_Hardening_Activity::OPTION;
		$box  = static function ( $key, $label ) use ( $s, $name ) {
			echo '<label><input type="checkbox" name="' . esc_attr( $name . '[' . $key . ']' ) . '" value="1" ' . checked( ! empty( $s[ $key ] ), true, false ) . '> ' . esc_html( $label ) . '</label><br>';
		};
		?>
		<h2 id="drx-activity-settings"><?php esc_html_e( 'Activity record', 'doctorx-hardening' ); ?></h2>
		<p class="description" style="max-width:760px"><?php esc_html_e( 'A record of who did what on the website: sign-ins and failed sign-ins (with the address they came from and the name that was tried), posts, pages, media, plugins, themes, updates, settings, users, comments, menus, widgets and Site Health. It is off until you switch it on. While it is off nothing is recorded.', 'doctorx-hardening' ); ?></p>
		<table class="form-table" role="presentation">
			<tr><th scope="row"><?php esc_html_e( 'Keep an activity record', 'doctorx-hardening' ); ?></th>
				<td><?php $box( 'on', __( 'Record what happens on the website', 'doctorx-hardening' ) ); ?></td></tr>
			<?php if ( ! empty( $s['on'] ) ) : ?>
			<tr><th scope="row"><label for="drx-a-keep"><?php esc_html_e( 'Keep events for', 'doctorx-hardening' ); ?></label></th>
				<td><input type="number" min="0" max="3650" id="drx-a-keep" name="<?php echo esc_attr( $name . '[keep_days]' ); ?>" value="<?php echo esc_attr( (string) $s['keep_days'] ); ?>" class="small-text"> <?php esc_html_e( 'days (0 keeps everything). Older events are removed once a day, and the removal is itself recorded.', 'doctorx-hardening' ); ?></td></tr>
			<tr><th scope="row"><?php esc_html_e( 'Addresses (IP)', 'doctorx-hardening' ); ?></th>
				<td><label><input type="radio" name="<?php echo esc_attr( $name . '[ip]' ); ?>" value="masked" <?php checked( 'full' !== $s['ip'] ); ?>> <?php esc_html_e( 'Keep them without their last part (192.0.2.x)', 'doctorx-hardening' ); ?></label><br>
					<label><input type="radio" name="<?php echo esc_attr( $name . '[ip]' ); ?>" value="full" <?php checked( 'full' === $s['ip'] ); ?>> <?php esc_html_e( 'Keep them whole, with the X-Forwarded-For addresses a proxy passes on (mention it in your privacy policy)', 'doctorx-hardening' ); ?></label></td></tr>
			<tr><th scope="row"><?php esc_html_e( 'Where to see it', 'doctorx-hardening' ); ?></th>
				<td><?php $box( 'dashboard', __( 'A box on the dashboard with the latest events', 'doctorx-hardening' ) ); ?>
					<?php $box( 'admin_bar', __( 'A link in the admin bar', 'doctorx-hardening' ) ); ?>
					<label><?php esc_html_e( 'Menu:', 'doctorx-hardening' ); ?> <select name="<?php echo esc_attr( $name . '[menu]' ); ?>">
						<option value="tools" <?php selected( self::place(), 'tools' ); ?>><?php esc_html_e( 'Under Tools', 'doctorx-hardening' ); ?></option>
						<option value="dashboard" <?php selected( self::place(), 'dashboard' ); ?>><?php esc_html_e( 'Under Dashboard', 'doctorx-hardening' ); ?></option>
						<option value="bottom" <?php selected( self::place(), 'bottom' ); ?>><?php esc_html_e( 'Its own, near the bottom', 'doctorx-hardening' ); ?></option>
						<option value="none" <?php selected( self::place(), 'none' ); ?>><?php esc_html_e( 'No menu entry (the dashboard box links to it)', 'doctorx-hardening' ); ?></option>
					</select></label>
					<label><?php esc_html_e( 'Events a page:', 'doctorx-hardening' ); ?> <input type="number" min="5" max="200" class="small-text" name="<?php echo esc_attr( $name . '[per_page]' ); ?>" value="<?php echo esc_attr( (string) $s['per_page'] ); ?>"></label>
					<label><?php esc_html_e( 'on the dashboard:', 'doctorx-hardening' ); ?> <input type="number" min="1" max="50" class="small-text" name="<?php echo esc_attr( $name . '[per_widget]' ); ?>" value="<?php echo esc_attr( (string) $s['per_widget'] ); ?>"></label>
					<?php if ( DoctorX_Hardening_Activity::is_on() ) : ?>
						<br><a href="<?php echo esc_url( DoctorX_Hardening_Activity_Admin::url() ); ?>"><?php esc_html_e( 'Open the activity record', 'doctorx-hardening' ); ?></a>
						&middot; <a href="<?php echo esc_url( DoctorX_Hardening_Activity_More::url() ); ?>" id="drx-a-more-link"><?php esc_html_e( 'More settings: alerts, forwarding, notes, maps and more (all off until you switch them on)', 'doctorx-hardening' ); ?></a>
					<?php endif; ?></td></tr>
			<tr><th scope="row"><?php esc_html_e( 'Who may read it', 'doctorx-hardening' ); ?></th>
				<td><label><input type="radio" name="<?php echo esc_attr( $name . '[viewers]' ); ?>" value="by_kind" <?php checked( 'admins' !== $s['viewers'] ); ?>> <?php esc_html_e( 'Administrators read everything. Editors read the events about what they can change themselves (posts, pages, media)', 'doctorx-hardening' ); ?></label><br>
					<label><input type="radio" name="<?php echo esc_attr( $name . '[viewers]' ); ?>" value="admins" <?php checked( 'admins' === $s['viewers'] ); ?>> <?php esc_html_e( 'Administrators only', 'doctorx-hardening' ); ?></label>
					<p class="description"><?php esc_html_e( 'Addresses (IP) are shown to administrators only.', 'doctorx-hardening' ); ?></p></td></tr>
			<tr><th scope="row"><?php esc_html_e( 'Feed', 'doctorx-hardening' ); ?></th>
				<td><?php $box( 'rss', __( 'Offer the record as an RSS feed, opened with a secret', 'doctorx-hardening' ) ); ?>
					<?php if ( ! empty( $s['rss'] ) && '' !== (string) $s['rss_secret'] ) : ?>
						<br><?php esc_html_e( 'Address:', 'doctorx-hardening' ); ?> <code id="drx-a-feed-url"><?php echo esc_html( DoctorX_Hardening_Activity_Extras::feed_url() ); ?></code>
						<br><?php esc_html_e( 'Secret:', 'doctorx-hardening' ); ?> <code id="drx-a-feed-secret"><?php echo esc_html( (string) $s['rss_secret'] ); ?></code>
						<p class="description"><?php esc_html_e( 'The secret is not part of the address, because addresses are written to server logs. In your feed reader, give any user name and the secret as the password. A tool can send it as "Authorization: Bearer" and the secret.', 'doctorx-hardening' ); ?></p>
						<p class="description"><?php esc_html_e( 'If the reader keeps asking for the password although it is right, your web server does not pass that header on to WordPress. Then send the secret in a header named "X-DoctorX-Feed-Secret".', 'doctorx-hardening' ); ?></p>
						<p class="description"><?php esc_html_e( 'Anybody who has the secret can read the whole record, addresses included. Keep it to yourself. If it gets out, make a new one.', 'doctorx-hardening' ); ?>
						<a href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=drxh_activity_rss_secret' ), 'drxh_activity_rss_secret' ) ); ?>"><?php esc_html_e( 'Make a new secret', 'doctorx-hardening' ); ?></a></p>
					<?php endif; ?></td></tr>
			<tr><th scope="row"><?php esc_html_e( 'Reactions', 'doctorx-hardening' ); ?></th>
				<td><?php $box( 'reactions', __( 'Let the people who read the record react to an event (👍 and more), and see who did', 'doctorx-hardening' ) ); ?></td></tr>
			<tr><th scope="row"><?php esc_html_e( 'WordPress\'s own files', 'doctorx-hardening' ); ?></th>
				<td><?php $box( 'core_files', __( 'Check WordPress\'s own files once a day against the checksums WordPress.org publishes, and record a file that was changed or is missing', 'doctorx-hardening' ) ); ?>
					<?php
					$cf = get_option( DoctorX_Hardening_Activity_Core_Files::STATE );
					if ( is_array( $cf ) && ! empty( $cf['at'] ) ) {
						/* translators: 1: date, 2: number of files checked, 3: number of files changed or missing */
						echo '<p class="description" id="drx-a-core-files">' . esc_html( sprintf( __( 'Last check: %1$s, %2$d files, %3$d changed or missing.', 'doctorx-hardening' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $cf['at'] ), (int) $cf['checked'], count( (array) $cf['files'] ) ) ) . '</p>';
					}
					?></td></tr>
			<tr><th scope="row"><?php esc_html_e( 'Log file', 'doctorx-hardening' ); ?></th>
				<td><?php $box( 'file', __( 'Also write each event to a log file, one file a day', 'doctorx-hardening' ) ); ?>
					<p class="description"><?php echo esc_html( sprintf( /* translators: %s: folder */ __( 'In %s, closed to the web (each file\'s name also carries a random part). Files older than the kept days are removed.', 'doctorx-hardening' ), str_replace( ABSPATH, '', DoctorX_Hardening_Activity_Origin::file_dir() ) ) ); ?></p></td></tr>
			<tr><th scope="row"><?php esc_html_e( 'Weekly email', 'doctorx-hardening' ); ?></th>
				<td><?php $box( 'report', __( 'Every Monday morning, email a summary of the past week', 'doctorx-hardening' ) ); ?>
					<label><?php esc_html_e( 'To:', 'doctorx-hardening' ); ?> <input type="text" class="regular-text" name="<?php echo esc_attr( $name . '[report_to]' ); ?>" value="<?php echo esc_attr( (string) $s['report_to'] ); ?>" placeholder="<?php echo esc_attr( (string) get_option( 'admin_email' ) ); ?>"></label>
					<p class="description"><?php esc_html_e( 'Empty: the site\'s administration address.', 'doctorx-hardening' ); ?></p></td></tr>
			<?php else : ?>
				<?php foreach ( array( 'keep_days', 'ip', 'dashboard', 'admin_bar', 'per_page', 'per_widget', 'viewers', 'rss', 'report', 'report_to', 'menu', 'file', 'reactions', 'core_files' ) as $k ) : ?>
					<input type="hidden" name="<?php echo esc_attr( $name . '[' . $k . ']' ); ?>" value="<?php echo esc_attr( (string) $s[ $k ] ); ?>">
				<?php endforeach; ?>
			<?php endif; ?>
		</table>
		<?php
	}

	/** Below the form: import from Simple History, and clearing the record (separate forms). */
	public static function tools_section() {
		if ( ! DoctorX_Hardening_Activity::is_on() || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		echo '<div id="drx-activity-tools" style="max-width:760px">';
		$done = DoctorX_Hardening_Hold::take_for( get_current_user_id(), 'imported' );
		if ( is_array( $done ) ) {
			/* translators: 1: events brought in, 2: events that were there already */
			echo '<div class="notice notice-success inline"><p>' . esc_html( sprintf( __( 'Brought in from Simple History: %1$s events (%2$s were already here).', 'doctorx-hardening' ), number_format_i18n( (int) $done['imported'] ), number_format_i18n( (int) $done['skipped'] ) ) ) . '</p></div>';
		}
		$sh = DoctorX_Hardening_Activity_Import::source_count();
		if ( $sh > 0 ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="drxh_activity_import">';
			wp_nonce_field( 'drxh_activity_import' );
			/* translators: %s: number of events */
			echo '<p>' . esc_html( sprintf( __( 'Simple History\'s tables hold %s events. Bring them into this record, with their dates, addresses, details and who did them. Running it again brings in only what is new. Simple History\'s own tables are not changed.', 'doctorx-hardening' ), number_format_i18n( $sh ) ) ) . ' <button class="button">' . esc_html__( 'Bring in Simple History\'s events', 'doctorx-hardening' ) . '</button></p></form>';
		}
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"' . DoctorX_Hardening_Admin::ask_first( __( 'Remove every event from the activity record? This cannot be undone.', 'doctorx-hardening' ), __( 'Clear the activity record', 'doctorx-hardening' ) ) . '><input type="hidden" name="action" value="drxh_activity_clear">'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- ask_first() returns attributes it escaped itself.
		wp_nonce_field( 'drxh_activity_clear' );
		echo '<p><button class="button button-link-delete">' . esc_html__( 'Clear the activity record', 'doctorx-hardening' ) . '</button></p></form>';
		echo '</div>';
	}
}
