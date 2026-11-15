<?php
/**
 * Settings → Hardening, tab "Content policy reports": the switch, the policy and what browsers reported.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Csp_Admin {

	public static function init() {
		foreach ( array( 'save', 'build', 'clear' ) as $do ) {
			add_action( 'admin_post_drxh_csp_' . $do, array( __CLASS__, 'do_' . $do ) );
		}
	}

	public static function url( $args = array() ) {
		return add_query_arg( array_merge( array( 'page' => DoctorX_Hardening_Admin::SLUG, 'tab' => DoctorX_Hardening_Csp::TAB ), $args ), admin_url( 'options-general.php' ) );
	}

	/** Only an administrator (each handler then checks that the request came from this screen's own form). */
	private static function allowed() {
		if ( ! current_user_can( DoctorX_Hardening_Admin::CAP ) ) {
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
	}

	/** @param string[] $lines What to say on the screen after the redirect. */
	private static function back( array $lines, $state = 'success' ) {
		set_transient( 'doctorx_hardening_csp_msg_' . get_current_user_id(), array( 'lines' => $lines, 'state' => $state ), 5 * MINUTE_IN_SECONDS );
		wp_safe_redirect( self::url() );
		exit;
	}

	/** Save: the switch and the policy (its words checked first). */
	public static function do_save() {
		self::allowed();
		check_admin_referer( 'drxh_csp_save' );
		$on     = empty( $_POST['drxh_csp_on'] ) ? 0 : 1;
		$raw    = isset( $_POST['drxh_csp_policy'] ) ? sanitize_textarea_field( wp_unslash( $_POST['drxh_csp_policy'] ) ) : ''; // Its words are checked below.
		$lines  = array();
		$state  = 'success';
		$policy = '';
		if ( '' !== trim( $raw ) ) {
			$check  = DoctorX_Hardening_Csp::check_policy( $raw );
			$policy = $check['policy'];
			if ( $check['errors'] ) {
				$state = 'warning';
				$lines = $check['errors'];
			}
		}
		if ( $on && '' === $policy && '' === trim( $raw ) ) {
			$built  = DoctorX_Hardening_Csp::build_from_site();
			$policy = $built['policy'];
			/* translators: %d: number of pages */
			$lines[] = sprintf( _n( 'A starting policy was built from %d page of your site.', 'A starting policy was built from %d pages of your site.', $built['pages'], 'doctorx-hardening' ), $built['pages'] );
			DoctorX_Hardening_Csp::save( array( 'built' => time() ) );
		}
		if ( $on && '' === $policy ) {
			$on      = 0;
			$state   = 'error';
			$lines[] = __( 'Nothing usable was left in the policy, so reports stay off.', 'doctorx-hardening' );
		}
		$before = DoctorX_Hardening_Csp::header_value_of( DoctorX_Hardening_Csp::settings() );
		DoctorX_Hardening_Csp::save( array( 'on' => $on, 'policy' => '' !== $policy ? $policy : DoctorX_Hardening_Csp::settings()['policy'] ) );
		$lines[] = $on ? __( 'Saved. Your pages now ask browsers to report, and nothing is blocked.', 'doctorx-hardening' ) : __( 'Saved. Reports are off.', 'doctorx-hardening' );
		if ( DoctorX_Hardening_Csp::header_value_of( DoctorX_Hardening_Csp::settings() ) !== $before ) {
			$lines = array_merge( $lines, self::caches_said( DoctorX_Hardening_Csp::empty_page_caches() ) );
		}
		self::back( $lines, $state );
	}

	/** Build a new starting policy from the site's pages (saved as the policy, the switch left as it is). */
	public static function do_build() {
		self::allowed();
		check_admin_referer( 'drxh_csp_build' );
		$built  = DoctorX_Hardening_Csp::build_from_site();
		$before = DoctorX_Hardening_Csp::header_value_of( DoctorX_Hardening_Csp::settings() );
		DoctorX_Hardening_Csp::save( array( 'policy' => $built['policy'], 'built' => time() ) );
		/* translators: %d: number of pages */
		$lines = array( sprintf( _n( 'A starting policy was built from %d page of your site.', 'A starting policy was built from %d pages of your site.', $built['pages'], 'doctorx-hardening' ), $built['pages'] ) );
		if ( DoctorX_Hardening_Csp::header_value_of( DoctorX_Hardening_Csp::settings() ) !== $before ) {
			$lines = array_merge( $lines, self::caches_said( DoctorX_Hardening_Csp::empty_page_caches() ) );
		}
		self::back( $lines );
	}

	/**
	 * What to say about page caches after the header changed.
	 *
	 * @param string[] $emptied Names of the caches emptied.
	 * @return string[]
	 */
	private static function caches_said( array $emptied ) {
		if ( $emptied ) {
			/* translators: %s: names of page cache plugins */
			return array( sprintf( __( 'Pages kept by %s were cleared.', 'doctorx-hardening' ), implode( ', ', $emptied ) ) );
		}
		return array();
	}

	/** Empty the reports gathered so far. */
	public static function do_clear() {
		self::allowed();
		check_admin_referer( 'drxh_csp_clear' );
		DoctorX_Hardening_Csp::forget_all();
		self::back( array( __( 'The reports gathered so far were removed.', 'doctorx-hardening' ) ) );
	}

	public static function render() {
		$s   = DoctorX_Hardening_Csp::settings();
		$msg = get_transient( 'doctorx_hardening_csp_msg_' . get_current_user_id() );
		if ( is_array( $msg ) && ! empty( $msg['lines'] ) ) {
			delete_transient( 'doctorx_hardening_csp_msg_' . get_current_user_id() );
			$class = in_array( $msg['state'], array( 'success', 'warning', 'error' ), true ) ? $msg['state'] : 'info';
			echo '<div class="notice notice-' . esc_attr( $class ) . '" id="drx-csp-msg">';
			foreach ( (array) $msg['lines'] as $line ) {
				echo '<p>' . esc_html( (string) $line ) . '</p>';
			}
			echo '</div>';
		}
		?>
		<h2 id="drx-csp"><?php esc_html_e( 'Content policy reports', 'doctorx-hardening' ); ?></h2>
		<p class="description" style="max-width:760px"><?php esc_html_e( 'A content policy tells browsers which websites your pages may load scripts, styles, pictures and fonts from. Before anybody makes a browser follow one, it helps to know what your pages really load. Switched on, your pages send the policy below in report-only form: browsers load and run everything as before and only tell this site what the policy would have blocked. What is kept: the day, the kind of thing, the website it came from, the page without anything after a question mark, the browser family and a count, for 30 days. No visitor address and no full browser details are kept.', 'doctorx-hardening' ); ?></p>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<input type="hidden" name="action" value="drxh_csp_save">
			<?php wp_nonce_field( 'drxh_csp_save' ); ?>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><?php esc_html_e( 'Gather reports', 'doctorx-hardening' ); ?></th>
					<td><label for="drx-csp-on"><input type="checkbox" id="drx-csp-on" name="drxh_csp_on" value="1" <?php checked( 1 === $s['on'] ); ?>> <?php esc_html_e( 'Ask browsers to report what this policy would block (nothing is blocked)', 'doctorx-hardening' ); ?></label></td>
				</tr>
				<tr>
					<th scope="row"><label for="drx-csp-policy"><?php esc_html_e( 'Policy', 'doctorx-hardening' ); ?></label></th>
					<td><textarea id="drx-csp-policy" name="drxh_csp_policy" rows="6" class="large-text code" aria-describedby="drx-csp-policy-help"><?php echo esc_textarea( str_replace( '; ', ";\n", $s['policy'] ) ); ?></textarea>
						<p class="description" id="drx-csp-policy-help"><?php esc_html_e( 'One directive per line, such as: script-src \'self\' https://example.com. Its words are checked when you save. Left empty, switching on builds a starting policy from your home page, your five newest pages and the newest post, listing or guide of each kind (12 pages at most). The addresses reports go to are added by the plugin.', 'doctorx-hardening' ); ?></p></td>
				</tr>
			</table>
			<p class="description" id="drx-csp-cache-help" style="max-width:760px"><?php esc_html_e( 'A page cache keeps pages with their headers, or without them. When you save a change here, the pages kept by WP Super Cache, W3 Total Cache and LiteSpeed Cache are cleared. With another page cache, or a cache at your host or CDN, clear it yourself after a change. A kept page that is sent without the header sends no reports, so reports then come from the pages made fresh.', 'doctorx-hardening' ); ?></p>
			<?php if ( function_exists( 'w3tc_pgcache_flush' ) ) : ?>
				<p class="description" id="drx-csp-w3tc" style="max-width:760px"><?php esc_html_e( 'W3 Total Cache keeps only the headers named in its Page Cache settings (Advanced, "Specify page headers"). Add Content-Security-Policy-Report-Only and Reporting-Endpoints there, or the pages it keeps send no reports.', 'doctorx-hardening' ); ?></p>
			<?php endif; ?>
			<?php submit_button(); ?>
		</form>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<input type="hidden" name="action" value="drxh_csp_build">
			<?php wp_nonce_field( 'drxh_csp_build' ); ?>
			<p><button class="button" id="drx-csp-build"><?php esc_html_e( 'Build a new starting policy from your pages', 'doctorx-hardening' ); ?></button>
			<?php if ( $s['built'] > 0 ) : ?>
				<span class="description">
				<?php
				/* translators: %s: date and time */
				echo esc_html( sprintf( __( 'Last built %s.', 'doctorx-hardening' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $s['built'] ) ) );
				?>
				</span>
			<?php endif; ?>
			</p>
		</form>
		<h2 id="drx-csp-reports"><?php esc_html_e( 'What browsers reported (last 30 days)', 'doctorx-hardening' ); ?></h2>
		<?php
		$rows = DoctorX_Hardening_Csp::summary();
		if ( ! $rows ) {
			echo '<p id="drx-csp-none">' . esc_html__( 'No reports yet.', 'doctorx-hardening' ) . '</p>';
			return;
		}
		?>
		<div style="overflow-x:auto">
		<table class="widefat striped" id="drx-csp-table">
			<thead><tr>
				<th scope="col"><?php esc_html_e( 'Directive', 'doctorx-hardening' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Blocked source', 'doctorx-hardening' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Reports', 'doctorx-hardening' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Pages', 'doctorx-hardening' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Browsers', 'doctorx-hardening' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Last day', 'doctorx-hardening' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Suggestion', 'doctorx-hardening' ); ?></th>
			</tr></thead>
			<tbody>
			<?php foreach ( $rows as $r ) : ?>
				<tr>
					<td><code><?php echo esc_html( $r['directive'] ); ?></code></td>
					<td><code><?php echo esc_html( $r['origin'] ); ?></code></td>
					<td><?php echo esc_html( number_format_i18n( $r['hits'] ) ); ?></td>
					<td>
					<?php
					/* translators: 1: number of pages, 2: path of the page with most reports */
					echo esc_html( sprintf( _n( '%1$d, such as %2$s', '%1$d, such as %2$s', $r['pages'], 'doctorx-hardening' ), $r['pages'], $r['top'] ) );
					?>
					</td>
					<td><?php echo esc_html( $r['families'] ); ?></td>
					<td><?php echo esc_html( $r['last'] ); ?></td>
					<td><?php echo esc_html( $r['suggestion'] ); ?></td>
				</tr>
			<?php endforeach; ?>
			</tbody>
		</table>
		</div>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<input type="hidden" name="action" value="drxh_csp_clear">
			<?php wp_nonce_field( 'drxh_csp_clear' ); ?>
			<p><button class="button" id="drx-csp-clear"><?php esc_html_e( 'Remove these reports', 'doctorx-hardening' ); ?></button></p>
		</form>
		<?php
	}
}
