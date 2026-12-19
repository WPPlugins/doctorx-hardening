<?php
/**
 * DoctorX Hardening: the data of one site of a network, for deleting the plugin (uninstall.php), for a site being
 * deleted (site-deleted.php) and for a site deleted while the plugin was not running there (below).
 *
 * This file needs WordPress only, not the rest of the plugin, so uninstall.php can use it.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

// Two copies of the plugin read together (deleted together) declare these once.
if ( ! function_exists( 'doctorx_hardening_site_tables' ) ) {
	/** The activity record (and its table name before 0.6.7). Moved here from uninstall.php (the site whose prefix $wpdb has now). */
	function doctorx_hardening_site_tables() {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $wpdb->prefix . 'drxh_activity' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.DirectDatabaseQuery.SchemaChange
		$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $wpdb->prefix . 'drx_activity' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.DirectDatabaseQuery.SchemaChange -- the table's name before 0.6.7, when the plugin is removed before it was renamed.
	}
	/**
	 * The notes kept on accounts for one site of a network (their keys carry the site's number, DoctorX_Hardening_Hold::meta_key()).
	 *
	 * @param int $site_id The site.
	 */
	function doctorx_hardening_site_meta_clear( $site_id ) {
		foreach ( array( 'show', 'reset', 'cf', 'cf_office', 'cf_stale', 'guard_msg', 'sectest', 'said', 'imported', 'backfilled', 'stopped', 'ch', 'places_msg', 'front_msg', 'signin_msg', 'scan_msg', 'fw_msg' ) as $name ) {
			delete_metadata( 'user', 0, '_drxh_hold_' . (int) $site_id . '_' . $name, '', true );
		}
	}
	/**
	 * A site's choice for deleting the plugin (0 when it has none).
	 *
	 * @param int $site_id The site (it exists).
	 * @return int
	 */
	function doctorx_hardening_site_choice( $site_id ) {
		return 0;
	}

	/**
	 * The private folders of a site outside its uploads folder, noted while it exists (WordPress removes the uploads folder).
	 *
	 * @param int $site_id The site (it exists).
	 * @return string[]
	 */
	function doctorx_hardening_site_dirs( $site_id ) {
		return array();
	}

	/**
	 * Remove a deleted site's data by its choice, as deleting the plugin does.
	 *
	 * @param int      $site_id The deleted site.
	 * @param int      $choice  Its choice.
	 * @param string[] $dirs    Its private folders.
	 */
	function doctorx_hardening_site_clear( $site_id, $choice, $dirs ) {
		global $wpdb;
		$was = $wpdb->set_blog_id( (int) $site_id );
		doctorx_hardening_site_tables();
		$wpdb->set_blog_id( $was );
		doctorx_hardening_site_meta_clear( $site_id );
	}

	/**
	 * What the plugin keeps of a deleted site by its choice, and for how long (array() when nothing is kept).
	 *
	 * @param int $choice  The site's choice.
	 * @param int $site_id The site.
	 * @return array
	 */
	function doctorx_hardening_site_kept( $choice, $site_id = 0 ) {
		return array();
	}

	/**
	 * Remove the records kept of a deleted site once their time is over. Returns what is still kept.
	 *
	 * @param int      $site_id The deleted site.
	 * @param int      $choice  Its choice.
	 * @param string[] $dirs    Its private folders.
	 * @return array
	 */
	function doctorx_hardening_site_kept_clear( $site_id, $choice, $dirs ) {
		return array();
	}

	/**
	 * What "Remove them" removes for a deleted site, by its choice.
	 *
	 * @param int $choice The site's choice.
	 * @return string
	 */
	function doctorx_hardening_site_rule_text( $choice ) {
		return __( 'Its activity record and the notes kept on accounts for that site go.', 'doctorx-hardening' );
	}
}

/*
 * DoctorX Hardening on a network: a site deleted while this plugin was not running where it was deleted, and the
 * records this plugin keeps of a deleted site.
 *
 * WordPress deletes a site from the network admin, where only the main site's plugins and the network-active plugins
 * run. This plugin, active on the deleted site only, is not there to remove that site's data. So each site where it runs
 * is noted in one network option with its own choice for deleting the plugin (and its private folders, if any). When
 * such a site is gone, a network admin sees it with a "Remove them" button that removes its data by that site's choice.
 * Records this plugin keeps of a deleted site are listed there too, with what they are and until when they are kept, and
 * a button that removes them once that time is over. The list shows on the network's Sites screen and on this plugin's
 * own Settings screens, to a network admin, and it can be closed. Deleting the plugin from the network
 * removes the data of the deleted sites too (uninstall.php). Nothing of this runs on a single site.
 */

if ( ! defined( 'DOCTORX_HARDENING_SITES_OPTION' ) ) {
	/** Network option: each site where the plugin ran => array( 'c' => its choice, 'd' => its private folders, 'g' => when it was found deleted, 'r' => 1 once its data was removed ). */
	define( 'DOCTORX_HARDENING_SITES_OPTION', 'doctorx_hardening_sites' );
}

if ( ! function_exists( 'doctorx_hardening_gone_list' ) ) {
	/**
	 * The network's list of sites where the plugin ran.
	 *
	 * @return array
	 */
	function doctorx_hardening_gone_list() {
		$all = is_multisite() ? get_site_option( DOCTORX_HARDENING_SITES_OPTION, array() ) : array();
		return is_array( $all ) ? $all : array();
	}

	/**
	 * Save the network's list (removed when it is empty).
	 *
	 * @param array $all The list.
	 */
	function doctorx_hardening_gone_save( $all ) {
		if ( $all ) {
			update_site_option( DOCTORX_HARDENING_SITES_OPTION, $all );
		} else {
			delete_site_option( DOCTORX_HARDENING_SITES_OPTION );
		}
	}

	/** Note this site and its choice in the network's list (not the main site, which cannot be deleted). Written only when something changed. */
	function doctorx_hardening_gone_note() {
		if ( ! is_multisite() || is_main_site() || wp_installing() ) {
			return;
		}
		$id  = get_current_blog_id();
		$now = array(
			'c' => (int) doctorx_hardening_site_choice( $id ),
			'd' => array_values( array_map( 'strval', (array) doctorx_hardening_site_dirs( $id ) ) ),
		);
		$all = doctorx_hardening_gone_list();
		if ( isset( $all[ $id ] ) && is_array( $all[ $id ] ) && empty( $all[ $id ]['g'] ) && ( $all[ $id ]['c'] ?? null ) === $now['c'] && ( $all[ $id ]['d'] ?? null ) === $now['d'] ) {
			return;
		}
		$all[ $id ] = $now;
		doctorx_hardening_gone_save( $all );
	}

	/**
	 * A site is being deleted while the plugin runs (its data goes by the rule of site-deleted.php). It stays on the
	 * list only when the plugin keeps records of it, else it is taken off.
	 *
	 * @param WP_Site $site The site being deleted.
	 */
	function doctorx_hardening_gone_deleting( $site ) {
		$id = is_object( $site ) && isset( $site->blog_id ) ? (int) $site->blog_id : 0;
		if ( $id <= 1 || is_main_site( $id ) ) {
			return;
		}
		$choice = (int) doctorx_hardening_site_choice( $id );
		$all    = doctorx_hardening_gone_list();
		if ( doctorx_hardening_site_kept( $choice, $id ) && ( ! function_exists( 'doctorx_hardening_site_made' ) || doctorx_hardening_site_made( $id ) ) ) {
			$all[ $id ] = array(
				'c' => $choice,
				'd' => array_values( array_map( 'strval', (array) doctorx_hardening_site_dirs( $id ) ) ),
				'g' => time(),
				'r' => 1,
			);
		} else {
			unset( $all[ $id ] );
		}
		doctorx_hardening_gone_save( $all );
	}

	/**
	 * The deleted sites on the list (ID => entry). A site counts as deleted when the network has no such site. A site
	 * found deleted for the first time gets the time it was found.
	 *
	 * @return array
	 */
	function doctorx_hardening_gone_sites() {
		$all = doctorx_hardening_gone_list();
		if ( ! $all ) {
			return array();
		}
		$ids  = array_map( 'intval', array_keys( $all ) );
		$live = array_map(
			'intval',
			get_sites(
				array(
					'site__in'   => $ids,
					'fields'     => 'ids',
					'number'     => 0,
					'network_id' => 0,
				)
			)
		);
		$gone    = array();
		$changed = false;
		foreach ( $ids as $id ) {
			if ( $id <= 1 || in_array( $id, $live, true ) || ! is_array( $all[ $id ] ) ) {
				continue;
			}
			if ( ! empty( $all[ $id ]['r'] ) && ! doctorx_hardening_site_kept( (int) ( $all[ $id ]['c'] ?? 0 ), $id ) ) {
				unset( $all[ $id ] ); // Its data was removed and nothing of it is kept any more.
				$changed = true;
				continue;
			}
			if ( empty( $all[ $id ]['g'] ) ) {
				$all[ $id ]['g'] = time();
				$changed         = true;
			}
			$gone[ $id ] = $all[ $id ];
		}
		if ( $changed ) {
			doctorx_hardening_gone_save( $all );
		}
		return $gone;
	}

	/**
	 * When the records kept of a deleted site may go: a time, or 0 when nothing is kept.
	 *
	 * @param int   $id    The deleted site's ID.
	 * @param array $entry Its entry on the list.
	 * @return int
	 */
	function doctorx_hardening_gone_until( $id, $entry ) {
		$rule = doctorx_hardening_site_kept( (int) ( $entry['c'] ?? 0 ), $id );
		if ( ! $rule ) {
			return 0;
		}
		if ( isset( $rule['until'] ) ) {
			return (int) $rule['until']; // A rule of each record's own date.
		}
		$from = (int) ( $entry['g'] ?? time() );
		if ( ! empty( $rule['year_end'] ) ) {
			$from = (int) gmmktime( 0, 0, 0, 1, 1, 1 + (int) gmdate( 'Y', $from ) );
		}
		return (int) strtotime( '+' . (int) $rule['years'] . ' years +' . (int) ( $rule['days'] ?? 0 ) . ' days', $from );
	}

	/**
	 * Remove one deleted site's data by its recorded choice, and the records kept of it when $kept is set and their time
	 * is over. The site leaves the list once nothing of it is kept.
	 *
	 * @param int  $id   The deleted site's ID.
	 * @param bool $kept Also the kept records.
	 */
	function doctorx_hardening_gone_remove( $id, $kept = false ) {
		$id   = (int) $id;
		$gone = doctorx_hardening_gone_sites();
		if ( $id <= 1 || ! isset( $gone[ $id ] ) ) {
			return;
		}
		$entry  = $gone[ $id ];
		$choice = (int) ( $entry['c'] ?? 0 );
		$dirs   = array_map( 'strval', (array) ( $entry['d'] ?? array() ) );
		if ( empty( $entry['r'] ) ) {
			doctorx_hardening_site_clear( $id, $choice, $dirs );
			$entry['r'] = 1;
		}
		$rule = doctorx_hardening_site_kept( $choice, $id );
		if ( $rule && $kept && time() >= doctorx_hardening_gone_until( $id, $entry ) ) {
			$rule = doctorx_hardening_site_kept_clear( $id, $choice, $dirs );
		}
		$all = doctorx_hardening_gone_list();
		if ( $rule ) {
			$all[ $id ] = $entry;
		} else {
			unset( $all[ $id ] );
		}
		doctorx_hardening_gone_save( $all );
	}

	/** Whether the list may show here: to a network admin, on the network's Sites screen and on this plugin's own Settings screens (Hardening, and the network's Down page). */
	function doctorx_hardening_gone_here() {
		if ( ! current_user_can( 'manage_network_options' ) ) {
			return false;
		}
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		$here   = $screen ? (string) $screen->id : '';
		return 'sites-network' === $here || 0 === strpos( $here, 'settings_page_doctorx-hardening' );
	}

	/** The list: each deleted site with data of this plugin left, and the records kept of it. */
	function doctorx_hardening_gone_notice() {
		if ( ! doctorx_hardening_gone_here() ) {
			return;
		}
		$gone = doctorx_hardening_gone_sites();
		if ( ! $gone ) {
			return;
		}
		$post = is_network_admin() ? get_admin_url( get_main_site_id(), 'admin-post.php' ) : admin_url( 'admin-post.php' );
		echo '<div class="notice notice-warning is-dismissible"><p><strong>' . esc_html__( 'DoctorX Hardening: data of deleted sites', 'doctorx-hardening' ) . '</strong></p><ul>';
		foreach ( $gone as $id => $entry ) {
			$choice = (int) ( $entry['c'] ?? 0 );
			$rule   = doctorx_hardening_site_kept( $choice, $id );
			if ( empty( $entry['r'] ) ) {
				echo '<li><form method="post" action="' . esc_url( $post ) . '">';
				/* translators: %d: the ID of a deleted site */
				echo esc_html( sprintf( __( 'Site %d was deleted while this plugin was not running there, so its data of that site is still in the database.', 'doctorx-hardening' ), (int) $id ) ) . ' ' . esc_html( doctorx_hardening_site_rule_text( $choice ) ) . ' ';
				echo '<input type="hidden" name="action" value="doctorx_hardening_gone_site"><input type="hidden" name="site" value="' . esc_attr( (string) (int) $id ) . '">';
				wp_nonce_field( 'doctorx_hardening_gone_site' );
				echo '<button type="submit" class="button">' . esc_html__( 'Remove them', 'doctorx-hardening' ) . '</button></form></li>';
			}
			if ( $rule ) {
				$until = doctorx_hardening_gone_until( $id, $entry );
				echo '<li><form method="post" action="' . esc_url( $post ) . '">';
				/* translators: 1: the ID of a deleted site, 2: what this plugin keeps of it */
				echo esc_html( sprintf( __( 'Kept of site %1$d: %2$s', 'doctorx-hardening' ), (int) $id, (string) $rule['what'] ) ) . ' ';
				/* translators: %s: a date */
				echo esc_html( sprintf( __( 'They are kept until %s.', 'doctorx-hardening' ), wp_date( get_option( 'date_format' ), $until ) ) ) . ' ';
				echo '<input type="hidden" name="action" value="doctorx_hardening_gone_site"><input type="hidden" name="kept" value="1"><input type="hidden" name="site" value="' . esc_attr( (string) (int) $id ) . '">';
				wp_nonce_field( 'doctorx_hardening_gone_site' );
				if ( time() >= $until ) {
					echo '<button type="submit" class="button">' . esc_html__( 'Remove the kept records', 'doctorx-hardening' ) . '</button>';
				} else {
					echo '<button type="button" class="button" disabled>' . esc_html__( 'Remove the kept records', 'doctorx-hardening' ) . '</button> ' . esc_html__( 'The button works once that date is past.', 'doctorx-hardening' );
				}
				echo '</form></li>';
			}
		}
		echo '</ul></div>';
	}

	/** The buttons: remove one deleted site's data (or its kept records, once their time is over), then back to the screen it came from. */
	function doctorx_hardening_gone_post() {
		check_admin_referer( 'doctorx_hardening_gone_site' );
		if ( ! current_user_can( 'manage_network_options' ) ) {
			wp_die( esc_html__( 'Only a network admin may remove the data of a deleted site.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		$id = isset( $_POST['site'] ) ? absint( wp_unslash( $_POST['site'] ) ) : 0;
		doctorx_hardening_gone_remove( $id, ! empty( $_POST['kept'] ) );
		$back = wp_get_referer();
		wp_safe_redirect( $back ? $back : network_admin_url() );
		exit;
	}

	/** Deleting the plugin from the network: the data of every deleted site on the list goes by its choice. Kept records stay, as they stay for a site that is not deleted. */
	function doctorx_hardening_gone_uninstall() {
		if ( ! is_multisite() ) {
			return;
		}
		foreach ( array_keys( doctorx_hardening_gone_sites() ) as $id ) {
			doctorx_hardening_gone_remove( (int) $id, false );
		}
		$all = doctorx_hardening_gone_list();
		foreach ( array_keys( $all ) as $id ) {
			if ( empty( $all[ $id ]['g'] ) ) {
				unset( $all[ $id ] ); // A site that is not deleted: this plugin's uninstall has handled it.
			}
		}
		doctorx_hardening_gone_save( $all );
	}
}

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) && is_multisite() && ! has_action( 'admin_init', 'doctorx_hardening_gone_note' ) ) {
	add_action( 'admin_init', 'doctorx_hardening_gone_note' );
	add_action( 'wp_uninitialize_site', 'doctorx_hardening_gone_deleting', 4 );
	add_action( 'network_admin_notices', 'doctorx_hardening_gone_notice' );
	add_action( 'admin_notices', 'doctorx_hardening_gone_notice' );
	add_action( 'admin_post_doctorx_hardening_gone_site', 'doctorx_hardening_gone_post' );
}
