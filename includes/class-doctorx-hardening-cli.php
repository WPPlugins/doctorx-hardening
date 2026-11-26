<?php
/**
 * WP-CLI: the ways back that need no browser.
 *
 *   wp doctorx-hardening unlock <address>     lift the sign-in pause of one address (also a login-guard must-use
 *                                             file's pause and a probe ban of it)
 *   wp doctorx-hardening unlock --all         lift every pause and ban
 *   wp doctorx-hardening locks                list the paused and banned addresses
 *   wp doctorx-hardening guard off            switch the password-guess lockout off
 *   wp doctorx-hardening door off             switch the hidden sign-in door off (wp-login.php answers again)
 *   wp doctorx-hardening door                 say where the sign-in page is
 *   wp doctorx-hardening unban <address>|--all  lift a probe ban
 *   wp doctorx-hardening names-back           before an earlier copy of the plugin is put back: its names again, and
 *                                             this plugin switched off
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

if ( defined( 'WP_CLI' ) && WP_CLI && class_exists( 'WP_CLI_Command' ) ) {

	/**
	 * The sign-in guard's ways back.
	 */
	class DoctorX_Hardening_CLI extends WP_CLI_Command {

		/**
		 * Lift the sign-in pause of an address, or of every address.
		 *
		 * ## OPTIONS
		 *
		 * [<address>]
		 * : The internet address.
		 *
		 * [--all]
		 * : Every paused address.
		 */
		public function unlock( $args, $assoc ) {
			$ip = isset( $args[0] ) ? (string) $args[0] : '';
			if ( '' === $ip && empty( $assoc['all'] ) ) {
				WP_CLI::error( 'Name an address, or use --all.' );
			}
			$n = DoctorX_Hardening_Guard::lift( empty( $assoc['all'] ) ? $ip : '' );
			$b = DoctorX_Hardening_Probe_Ban::lift( empty( $assoc['all'] ) ? $ip : '' ); // So the address can open the site and sign in again.
			WP_CLI::success( sprintf( '%d pause(s) lifted, %d probe ban(s) lifted.', $n, $b ) );
		}

		/**
		 * List the paused addresses.
		 */
		public function locks( $args, $assoc ) {
			$rows = array();
			foreach ( DoctorX_Hardening_Guard::paused() as $ip => $p ) {
				$rows[] = array( 'address' => $ip, 'until' => wp_date( 'Y-m-d H:i', $p['until'] ), 'why' => $p['why'] );
			}
			if ( function_exists( 'drx_lg_state' ) ) {
				foreach ( (array) drx_lg_state()['locks'] as $ip => $l ) {
					if ( (int) ( $l['until'] ?? 0 ) > time() ) {
						$rows[] = array( 'address' => $ip, 'until' => wp_date( 'Y-m-d H:i', (int) $l['until'] ), 'why' => 'login-guard must-use file: ' . (string) ( $l['why'] ?? '' ) );
					}
				}
			}
			foreach ( DoctorX_Hardening_Probe_Ban::current() as $ip => $bn ) {
				$rows[] = array( 'address' => $ip, 'until' => wp_date( 'Y-m-d H:i', (int) $bn['until'] ), 'why' => 'probe ban: ' . (string) $bn['why'] );
			}
			if ( ! $rows ) {
				WP_CLI::log( 'No address is paused.' );
				return;
			}
			WP_CLI\Utils\format_items( 'table', $rows, array( 'address', 'until', 'why' ) );
		}

		/**
		 * Switch the password-guess lockout off (or on).
		 *
		 * ## OPTIONS
		 *
		 * <state>
		 * : off or on
		 */
		public function guard( $args ) {
			$on = isset( $args[0] ) && 'on' === $args[0];
			DoctorX_Hardening_Guard::switch_to( 'lockout', $on ); // With the steps Settings, Hardening takes after its save.
			WP_CLI::success( $on ? 'The password-guess lockout is on.' : 'The password-guess lockout is off.' );
		}

		/**
		 * Say where the sign-in page is, or switch the hidden door off.
		 *
		 * ## OPTIONS
		 *
		 * [<state>]
		 * : off
		 */
		public function door( $args ) {
			if ( isset( $args[0] ) && 'off' === $args[0] ) {
				DoctorX_Hardening_Guard::switch_to( 'door', false );
				WP_CLI::success( 'The hidden sign-in door is off: the sign-in page is ' . wp_login_url() );
				return;
			}
			WP_CLI::log( DoctorX_Hardening_Door::active() ? 'The sign-in page is ' . DoctorX_Hardening_Door::url() : 'The hidden door is off: the sign-in page is ' . wp_login_url() );
		}

		/**
		 * Lift a probe ban.
		 *
		 * ## OPTIONS
		 *
		 * [<address>]
		 * : The internet address.
		 *
		 * [--all]
		 * : Every ban.
		 */
		public function unban( $args, $assoc ) {
			$ip = isset( $args[0] ) ? (string) $args[0] : '';
			if ( '' === $ip && empty( $assoc['all'] ) ) {
				WP_CLI::error( 'Name an address, or use --all.' );
			}
			$n = DoctorX_Hardening_Probe_Ban::lift( empty( $assoc['all'] ) ? $ip : '' );
			WP_CLI::success( sprintf( '%d ban(s) lifted.', $n ) );
		}

		/**
		 * Before an earlier copy of the plugin (from before 0.6.7) is put back: two-step sign-in's account keys and the
		 * activity record's table get the names that copy reads, and this plugin is switched off so that it does not
		 * move them again. Then put the earlier copy in place and switch it on.
		 *
		 * @subcommand names-back
		 */
		public function names_back( $args, $assoc ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
			$plugin = plugin_basename( DOCTORX_HARDENING_DIR . 'doctorx-hardening.php' );
			// Quietly: this is a swap of copies, not two-step sign-in stopping. Off wherever it is on: on a network, the
			// whole network and every site that switched it on itself (the account keys are shared by all sites, so one
			// site still running this copy would move them forward again before the earlier copy is in place).
			if ( is_multisite() && is_plugin_active_for_network( $plugin ) ) {
				deactivate_plugins( $plugin, true, true );
			}
			$off = array();
			foreach ( is_multisite() ? get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) : array( 0 ) as $site ) {
				if ( $site ) {
					switch_to_blog( (int) $site );
				}
				if ( in_array( $plugin, (array) get_option( 'active_plugins', array() ), true ) ) {
					deactivate_plugins( $plugin, true, false );
					$off[] = $site ? home_url( '/' ) : '';
				}
				if ( $site ) {
					restore_current_blog();
				}
			}
			if ( is_multisite() && $off ) {
				WP_CLI::log( 'Switched off on: ' . implode( ', ', $off ) . '. Switch it on there again after the earlier copy is in place.' );
			}
			$done = DoctorX_Hardening::names_back();
			if ( 'kept-table' === $done ) {
				WP_CLI::warning( 'The database did not rename the activity record\'s table. Account keys have their earlier names.' );
			}
			WP_CLI::success( 'Names moved back and the plugin switched off. Put the earlier copy in place now, then switch it on.' );
		}
	}

	WP_CLI::add_command( 'doctorx-hardening', 'DoctorX_Hardening_CLI' );
}
