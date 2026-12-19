<?php
/**
 * Settings → Hardening: one switch per protection, and the contact for security.txt.
 *
 * Saving goes through WordPress's own options.php, which checks the form's nonce and that the
 * person may manage options before anything is stored.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Admin {

	const CAP   = 'manage_options';
	const SLUG  = 'doctorx-hardening';
	const GROUP = 'doctorx_hardening';

	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_init', array( __CLASS__, 'register' ) );
		add_action( 'admin_post_doctorx_hardening_sectest', array( __CLASS__, 'sec_test' ) );
		add_action( 'admin_notices', array( __CLASS__, 'whats_new' ) );
		add_action( 'admin_notices', array( __CLASS__, 'stopped_notice' ) );
		add_action( 'admin_notices', array( __CLASS__, 'switched_on_notice' ) );
		add_action( 'admin_post_drxh_hide_note', array( __CLASS__, 'hide_note' ) );
		add_filter( 'plugin_row_meta', array( __CLASS__, 'row_link' ), 10, 2 );
	}

	/**
	 * Filter plugin_row_meta: on the Plugins screen, this plugin's own row links to what activating it switched on,
	 * until that note was seen on Settings → Hardening (no note on the Plugins screen itself).
	 *
	 * @param array  $meta The row's links.
	 * @param string $file The plugin of the row.
	 * @return array
	 */
	public static function row_link( $meta, $file ) {
		if ( plugin_basename( DOCTORX_HARDENING_DIR . 'doctorx-hardening.php' ) === $file && '2' === (string) get_option( 'doctorx_hardening_seen_030' ) && current_user_can( self::CAP ) ) {
			$meta[] = '<a href="' . esc_url( self::url() ) . '"><strong>' . esc_html__( 'See what it switched on', 'doctorx-hardening' ) . '</strong></a>';
		}
		return $meta;
	}

	/** The account key of the notes a person chose to hide (a list of note names). */
	const HIDDEN_META = 'drxh_notes_hidden';

	/**
	 * Has the signed-in person hidden this note?
	 *
	 * @param string $note Note name.
	 * @return bool
	 */
	public static function hidden( $note ) {
		return in_array( (string) $note, (array) get_user_meta( get_current_user_id(), self::HIDDEN_META, true ), true );
	}

	/**
	 * The "Hide this note" link of a lasting note (the note's own close button hides it only until the next screen).
	 *
	 * @param string $note Note name.
	 * @return string HTML.
	 */
	public static function hide_link( $note ) {
		$url = wp_nonce_url( add_query_arg( array( 'action' => 'drxh_hide_note', 'note' => $note ), admin_url( 'admin-post.php' ) ), 'drxh_hide_note_' . $note );
		return ' <a href="' . esc_url( $url ) . '">' . esc_html__( 'Hide this note', 'doctorx-hardening' ) . '</a>';
	}

	/** admin-post: hide a lasting note for the signed-in person (nonce of that note, any signed-in person, own account only). */
	public static function hide_note() {
		$note = isset( $_GET['note'] ) ? sanitize_key( wp_unslash( $_GET['note'] ) ) : ''; // The nonce names this note: checked on the next line, before anything is used.
		check_admin_referer( 'drxh_hide_note_' . $note );
		if ( '' === $note || ! current_user_can( 'read' ) ) {
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		$list   = (array) get_user_meta( get_current_user_id(), self::HIDDEN_META, true );
		$list[] = $note;
		update_user_meta( get_current_user_id(), self::HIDDEN_META, array_values( array_unique( array_slice( array_map( 'sanitize_key', $list ), -20 ) ) ) );
		wp_safe_redirect( wp_get_referer() ? wp_get_referer() : admin_url() );
		exit;
	}

	/**
	 * Once, after the plugin was activated by hand on a site that never had it: what was switched on, in plain words,
	 * with the one change search engines can see (author pages and links go to the home page), and where to change it.
	 * The mark is the same setting the "what is new" note reads (loaded with the site's other settings, so no screen
	 * pays a look-up for it): 2 = activated by hand and not told yet; it becomes 1 once the note was shown.
	 */
	public static function switched_on_notice() {
		if ( ! current_user_can( self::CAP ) || '2' !== (string) get_option( 'doctorx_hardening_seen_030' ) ) {
			return;
		}
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( $screen && method_exists( $screen, 'is_block_editor' ) && $screen->is_block_editor() ) {
			return; // The block editor hides notes of this kind: kept for the next screen, so the one showing is seen.
		}
		if ( ! self::notice_screen() ) {
			return; // Shown on this plugin's own screens only, kept until one is opened (the Plugins screen links there).
		}
		update_option( 'doctorx_hardening_seen_030', 1, true );
		$on = array();
		foreach ( self::protections() as $key => $text ) {
			if ( DoctorX_Hardening::is_on( $key ) && ( 'two_step' !== $key || DoctorX_Hardening_Two_Step::available() ) ) {
				$on[ $key ] = $text[0];
			}
		}
		if ( ! $on ) {
			return; // Everything was switched off before anybody looked (by code, or a saved row): nothing to tell.
		}
		$link = '<a href="' . esc_url( self::url() ) . '">' . esc_html__( 'Settings → Hardening', 'doctorx-hardening' ) . '</a>';
		echo '<div class="notice notice-warning is-dismissible" id="drx-hardening-switched-on"><p><strong>' . esc_html__( 'DoctorX Hardening switched these protections on:', 'doctorx-hardening' ) . '</strong></p><ul style="list-style:disc;margin-left:2em">';
		foreach ( $on as $label ) {
			echo '<li>' . esc_html( $label ) . '</li>';
		}
		echo '</ul>';
		if ( isset( $on['author_lookups'] ) ) {
			/* translators: %s: the name of the switch, as on the settings screen */
			echo '<p>' . esc_html( sprintf( __( 'Visitors and search engines see one of them: author pages and addresses like ?author=1 now go to the home page, author links point to the home page, and authors are left out of the sitemap. If your site shows author pages to visitors, untick "%s".', 'doctorx-hardening' ), $on['author_lookups'] ) ) . '</p>';
		}
		if ( isset( $on['two_step'] ) ) {
			echo '<p>' . esc_html__( 'Two-step sign-in is only offered: nobody is asked for a code until they set it up for themselves.', 'doctorx-hardening' ) . '</p>';
		}
		/* translators: %s: link to the settings screen */
		echo '<p>' . wp_kses( sprintf( __( 'To switch any of them off, go to %s. This note is shown once.', 'doctorx-hardening' ), $link ), array( 'a' => array( 'href' => array() ) ) ) . '</p></div>';
	}

	/**
	 * After "Offer two-step sign-in" was unticked and saved: say on the screen what became of
	 * telling people. The emails are the only other word of it, and when the site's mail system
	 * takes nothing, this is the only one.
	 */
	public static function stopped_notice() {
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( ! $screen || 'settings_page_' . self::SLUG !== $screen->id || ! current_user_can( self::CAP ) ) {
			return; // Whoever pressed Save comes back to this screen; no other screen pays a look-up for it.
		}
		$done = DoctorX_Hardening_Hold::take_for( get_current_user_id(), 'stopped' );
		if ( ! is_array( $done ) || ! isset( $done['told'], $done['missed'] ) ) {
			return;
		}
		if ( DoctorX_Hardening::is_on( 'two_step' ) ) {
			return; // It was switched back on meanwhile: "is now off" would no longer be true.
		}
		$all   = (int) $done['told'] + (int) $done['missed'];
		$names = isset( $done['names'] ) && is_array( $done['names'] ) ? array_map( 'strval', $done['names'] ) : array();
		$says  = array( __( 'Two-step sign-in is now off for everybody: a password alone signs each account in.', 'doctorx-hardening' ) );
		if ( (int) $done['missed'] > 0 ) {
			/* translators: 1: number of people who had two-step sign-in, 2: how many of them could not be told, 3: their names */
			$says[] = sprintf( __( 'People who had it on: %1$d. Could not be told by email: %2$d (the site\'s mail system did not take the message, or there were too many to write to in one go). Please tell them yourself: %3$s.', 'doctorx-hardening' ), $all, (int) $done['missed'], DoctorX_Hardening_Two_Step::names_line( $names, (int) $done['missed'] ) );
		} else {
			/* translators: %d: number of people */
			$says[] = sprintf( _n( '%d person had it on, and has been told by email.', '%d people had it on, and have been told by email.', $all, 'doctorx-hardening' ), $all );
		}
		if ( (int) $done['missed'] > count( $names ) ) {
			$says[] = __( 'Not everybody is named here: once the box is ticked again, each profile under Users says whether two-step sign-in was set up.', 'doctorx-hardening' );
		}
		if ( empty( $done['owner'] ) ) {
			$says[] = __( 'The message about it to the site\'s administration address could not be sent.', 'doctorx-hardening' );
		}
		echo '<div class="notice notice-' . ( (int) $done['missed'] > 0 || empty( $done['owner'] ) ? 'warning' : 'info' ) . ' is-dismissible" id="drx-two-step-stopped-note"><p>' . esc_html( implode( ' ', $says ) ) . '</p></div>';
	}

	/**
	 * Run when the plugin is activated. A site that installs it now has just read what it does;
	 * the note about what is new is for sites that had an earlier version and were updated in
	 * place (an update does not run this). An earlier version stored nothing unless a switch was
	 * changed, so the one case that can be told apart is kept: saved choices that know nothing
	 * of the newer switches come from 0.2.0, and that site gets the note too.
	 *
	 * @param bool $network_wide Activated for every site of a network at once.
	 */
	public static function activated( $network_wide = false ) {
		if ( $network_wide && is_multisite() ) {
			// One mark for the whole network: no site of it is shown a note about an update that never happened there.
			add_site_option( 'doctorx_hardening_seen_030', 1 );
			return;
		}
		$saved = get_option( DoctorX_Hardening::OPTION );
		// Nothing of the plugin on this site yet: no row of choices at all (asked with a default of its own: in wp-admin the
		// registered default would answer otherwise, and a row that cannot be read is no "nothing"), and no mark of an
		// earlier activation or of a look at its screen (nor of an activation for the whole network).
		$first = null === get_option( DoctorX_Hardening::OPTION, null ) && false === get_option( 'doctorx_hardening_seen_030' ) && ! ( is_multisite() && get_site_option( 'doctorx_hardening_seen_030' ) );
		if ( $first && ! self::by_installer() ) {
			// Activated by hand on a site that never had it: every protection is on now. Say so once (switched_on_notice).
			add_option( 'doctorx_hardening_seen_030', 2 );
		}
		if ( ! is_array( $saved ) || array_key_exists( 'rest_index', $saved ) ) {
			add_option( 'doctorx_hardening_seen_030', 1 );
		}
		if ( $first && self::by_installer() ) {
			// Switched on together with other DoctorX plugins by their installer: nobody has read what each
			// protection does. One of them changes what VISITORS see (author pages go to the home page, author
			// links point home), so that one starts off and is left for a person to decide; the settings screen
			// says so until the settings are saved. The others start on, as always. Never on a site that has
			// saved choices or was marked by an earlier activation: what was in force there stays in force.
			// (A site that last ran 0.2.0 and never saved anything left no trace, and counts as new.)
			self::$own_row = true; // (Where the settings are registered already, WordPress cleans the row as it cleans the form's: see sanitize().)
			try {
				add_option( DoctorX_Hardening::OPTION, array_merge( DoctorX_Hardening::defaults(), array( 'author_lookups' => 0, 'left_for_you' => 1 ) ) );
			} finally {
				self::$own_row = false;
			}
		}
	}

	/** @var bool True while activated() writes the installer's row. */
	private static $own_row = false;

	/**
	 * Is the plugin being switched on by DoctorX's own installer (the free plugins that come with a
	 * purchase, installed together), and not by a person on the Plugins screen?
	 *
	 * @return bool
	 */
	private static function by_installer() {
		$kit = class_exists( 'DRX_Updater_Kit', false ) && is_callable( array( 'DRX_Updater_Kit', 'installing' ) ) && true === DRX_Updater_Kit::installing();
		/**
		 * Whether DoctorX Hardening is being switched on by an installer on a person's behalf (true), or by a
		 * person themselves. With true, on a site that never had the plugin, "Keep usernames out of author
		 * pages and links" starts unticked.
		 *
		 * @param bool $kit What DoctorX's own installer says.
		 */
		return true === apply_filters( 'doctorx_hardening_by_installer', $kit );
	}

	/**
	 * For a site that came from 0.2.0 by an update: say what is new and on, until an
	 * administrator has opened the settings screen. (0.2.0 stored nothing on a site that kept
	 * its switches as they were, so the saved choices cannot tell; a mark written at
	 * activation and on the settings screen does.)
	 */
	public static function whats_new() {
		if ( ! current_user_can( self::CAP ) || get_option( 'doctorx_hardening_seen_030' ) || ( is_multisite() && get_site_option( 'doctorx_hardening_seen_030' ) ) || ! self::notice_screen() || self::hidden( 'whats_new' ) ) {
			return;
		}
		$link = '<a href="' . esc_url( self::url() ) . '">' . esc_html__( 'Settings → Hardening', 'doctorx-hardening' ) . '</a>';
		$text = DoctorX_Hardening_Two_Step::available()
			/* translators: %s: link to the settings screen */
			? sprintf( __( 'New in DoctorX Hardening: the list of what your site can do (/wp-json/) is now hidden from visitors, each person can add a code from their phone to their sign-in, and the plugin can serve a security.txt file. If something on your site stops finding its way, untick "Hide the list of what your site can do from visitors" on %s.', 'doctorx-hardening' ), $link )
			/* translators: %s: link to the settings screen */
			: sprintf( __( 'New in DoctorX Hardening: the list of what your site can do (/wp-json/) is now hidden from visitors, and the plugin can serve a security.txt file. If something on your site stops finding its way, untick "Hide the list of what your site can do from visitors" on %s.', 'doctorx-hardening' ), $link );
		echo '<div class="notice notice-info is-dismissible" id="drx-hardening-new"><p>' . wp_kses( $text, array( 'a' => array( 'href' => array() ) ) ) . self::hide_link( 'whats_new' ) . '</p></div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- hide_link() escapes its own parts.
	}

	public static function url() {
		return admin_url( 'options-general.php?page=' . self::SLUG );
	}

	/**
	 * Notes that stay until something is done (what is new, security.txt running out, a wp-config way back left in
	 * place) show only on this plugin's own screens: Settings → Hardening, Users → Two-step sign-in and the activity
	 * record's screens. Each can be hidden.
	 *
	 * @return bool
	 */
	public static function notice_screen() {
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( ! $screen ) {
			return true; // No admin screen at all (WP-CLI, a check file): nothing to keep the note from.
		}
		$id = (string) $screen->id;
		if ( 'settings_page_' . self::SLUG === $id ) {
			return true;
		}
		foreach ( array( DoctorX_Hardening_Two_Step::SLUG, 'drxh-activity' ) as $slug ) {
			if ( false !== strpos( $id, '_page_' . $slug ) ) {
				return true; // users_page_drx-two-step, tools_page_drxh-activity, admin_page_drxh-activity-insights...
			}
		}
		return false;
	}

	public static function menu() {
		add_options_page( __( 'Hardening', 'doctorx-hardening' ), __( 'Hardening', 'doctorx-hardening' ), self::CAP, self::SLUG, array( __CLASS__, 'render' ) );
	}

	public static function register() {
		register_setting(
			self::GROUP,
			DoctorX_Hardening::OPTION,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( __CLASS__, 'sanitize' ),
				'default'           => DoctorX_Hardening::defaults(),
				'show_in_rest'      => false,
			)
		);
		DoctorX_Hardening_Activity_Admin::register();
	}

	/**
	 * Only the known settings are kept. A switch is 1 (on) or 0 (off); an unticked box is "off".
	 * The security contact is kept only when it is an email address, a web address on HTTPS or a
	 * phone number with its country code; giving or changing one confirms it for 360 days.
	 */
	public static function sanitize( $input ) {
		static $said = array(); // WordPress can run this twice for one save; each message is said once.
		if ( self::$own_row ) {
			return $input; // The row activated() writes for the installer is no form: it goes in as it is, with its mark.
		}
		$input = is_array( $input ) ? $input : array();
		$clean = array();
		foreach ( DoctorX_Hardening::switches() as $key ) {
			$clean[ $key ] = empty( $input[ $key ] ) ? 0 : 1;
		}
		$now     = DoctorX_Hardening::settings(); // What is saved now.
		$changed = false;
		foreach ( array( 'sec_contact', 'sec_contact2' ) as $key ) {
			$raw = isset( $input[ $key ] ) && is_scalar( $input[ $key ] ) ? trim( (string) $input[ $key ] ) : '';
			// A web address keeps its percent signs (cleaning it as plain text would take them out); anything else is plain text.
			$typed = 0 === stripos( $raw, 'https://' ) ? DoctorX_Hardening_Security_Txt::https_url( $raw ) : trim( sanitize_text_field( $raw ) );
			if ( '' !== $raw && ( '' === $typed || '' === DoctorX_Hardening_Security_Txt::contact_uri( $typed ) ) ) {
				// A mistyped contact does not wipe the one that was there, and with it the file.
				$clean[ $key ] = (string) $now[ $key ];
				if ( ! isset( $said[ $key ] ) ) {
					$said[ $key ] = 1;
					add_settings_error( self::GROUP, 'drxh_' . $key, __( 'The security contact you typed was not saved: it has to be an email address, a web address that starts with https://, or a phone number with + and the country code (for example +1 416 555 0123). What was there before is kept.', 'doctorx-hardening' ) );
				}
			} else {
				$clean[ $key ] = $typed;
			}
			$changed = $changed || $clean[ $key ] !== (string) $now[ $key ];
		}
		$raw                 = isset( $input['sec_policy'] ) && is_scalar( $input['sec_policy'] ) ? trim( (string) $input['sec_policy'] ) : '';
		$policy              = DoctorX_Hardening_Security_Txt::https_url( $raw );
		$clean['sec_policy'] = $policy;
		if ( '' !== $raw && '' === $policy ) {
			$clean['sec_policy'] = (string) $now['sec_policy'];
			if ( ! isset( $said['sec_policy'] ) ) {
				$said['sec_policy'] = 1;
				add_settings_error( self::GROUP, 'drxh_sec_policy', __( 'The address of your policy was not saved: it has to be a web address that starts with https://. What was there before is kept.', 'doctorx-hardening' ) );
			}
		}
		$changed = $changed || $clean['sec_policy'] !== (string) $now['sec_policy'];
		if ( '' !== $clean['sec_contact'] || '' !== $clean['sec_contact2'] ) {
			// The date on the file says "somebody looked at this contact then". It is set when a contact
			// is given or changed, and when Save is pressed after the reminder (or after the file ran
			// out): not by a save made for some other switch, months in, without a look at the contact.
			$state = DoctorX_Hardening_Security_Txt::state();
			if ( $changed || $state['confirmed'] <= 0 || DoctorX_Hardening_Security_Txt::expires() - time() < DoctorX_Hardening_Security_Txt::REMIND_DAYS * DAY_IN_SECONDS ) {
				DoctorX_Hardening_Security_Txt::confirm();
			}
		}
		return $clean;
	}

	/** "Check that visitors can read it": fetch the file as a visitor would and say what came back. */
	public static function sec_test() {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'doctorx_hardening_sectest' );
		DoctorX_Hardening_Hold::put_for( get_current_user_id(), 'sectest', DoctorX_Hardening_Security_Txt::self_test(), 5 * MINUTE_IN_SECONDS );
		wp_redirect( self::url() . '#drx-security-txt' ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- this plugin's own screen.
		exit;
	}

	/** The switches, in the order they appear: label and a one-line explanation. */
	private static function protections() {
		return array(
			'hide_users'     => array(
				__( 'Hide the list of user accounts from visitors', 'doctorx-hardening' ),
				__( 'People who are not signed in can no longer read your usernames from /wp-json/wp/v2/users.', 'doctorx-hardening' ),
			),
			'author_lookups' => array(
				__( 'Keep usernames out of author pages and links', 'doctorx-hardening' ),
				__( 'Author pages and ?author=1 style addresses go to the home page, author links point home, and authors are left out of the sitemap.', 'doctorx-hardening' ),
			),
			'language_paths' => array(
				__( 'No guessed pages for language-style addresses', 'doctorx-hardening' ),
				__( 'An address like /fr/ or /en-us/ shows "not found" instead of WordPress sending the visitor to a page whose name happens to start with those letters.', 'doctorx-hardening' ),
			),
			'rest_index'     => array(
				__( 'Hide the list of what your site can do from visitors', 'doctorx-hardening' ),
				__( 'WordPress answers anybody who asks /wp-json/ with every address of every plugin on the site, which tells a stranger what is installed and where to probe. Visitors, and signed-in customers or subscribers, now get that answer without the list. People who work on the site (who can edit posts or other entries), and apps signed in as them, still get all of it, and no address stops working. Switch this off if an outside app or a script of your theme finds its way by that list without signing in.', 'doctorx-hardening' ),
			),
			'two_step'       => array(
				__( 'Offer two-step sign-in', 'doctorx-hardening' ),
				DoctorX_Hardening_Two_Step::available()
					? __( 'Each person can add a second step to their own sign-in: a six-digit code from an authenticator app on their phone, under Users (or Profile) → Two-step sign-in. Nothing changes for anybody until they switch it on for themselves. Switching this off here stops the second step for everybody: their password alone then signs them in, and each of them is told by email when you save (what they set up is kept).', 'doctorx-hardening' )
					: ( is_multisite()
						? __( 'Not available on a multisite network in this version: a sign-in on one site of a network is good for all of them, and this switch is per site. Nobody is asked for a code.', 'doctorx-hardening' )
						: __( 'Switched off for this site by other code on it (a plugin, the theme, or a line a developer added, through the filter doctorx_hardening_two_step_available). Nobody is asked for a code, whatever this box says. Whoever built the site can say which code that is.', 'doctorx-hardening' ) ),
			),
		);
	}

	public static function render() {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html__( 'You do not have permission to see this page.', 'doctorx-hardening' ) );
		}
		$settings = DoctorX_Hardening::settings();
		$name     = DoctorX_Hardening::OPTION;
		$left     = DoctorX_Hardening::left_for_you(); // "Author pages" was left off by DoctorX's installer, and nobody has saved the settings since.
		// Which tab to show (a link, no form, nothing changed): sanitized as read and only ever one of the screen's own tab names.
		$tab      = isset( $_GET['tab'] ) && in_array( sanitize_key( wp_unslash( $_GET['tab'] ) ), array( DoctorX_Hardening_Guard_Admin::TAB, DoctorX_Hardening_Login_Admin::TAB, DoctorX_Hardening_Csp::TAB, DoctorX_Hardening_Places::TAB, DoctorX_Hardening_Firewall_Admin::TAB, DoctorX_Hardening_Scan::TAB ), true ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		?>
		<div class="wrap">
			<h1><?php esc_html_e( 'Hardening', 'doctorx-hardening' ); ?></h1>
			<nav class="nav-tab-wrapper" aria-label="<?php esc_attr_e( 'Hardening screens', 'doctorx-hardening' ); ?>">
				<a href="<?php echo esc_url( self::url() ); ?>" class="nav-tab<?php echo '' === $tab ? ' nav-tab-active' : ''; ?>"<?php echo '' === $tab ? ' aria-current="page"' : ''; ?>><?php esc_html_e( 'Protections', 'doctorx-hardening' ); ?></a>
				<a href="<?php echo esc_url( DoctorX_Hardening_Guard_Admin::url() ); ?>" class="nav-tab<?php echo DoctorX_Hardening_Guard_Admin::TAB === $tab ? ' nav-tab-active' : ''; ?>"<?php echo DoctorX_Hardening_Guard_Admin::TAB === $tab ? ' aria-current="page"' : ''; ?>><?php esc_html_e( 'Sign-in and server', 'doctorx-hardening' ); ?></a>
				<a href="<?php echo esc_url( DoctorX_Hardening_Login_Admin::url() ); ?>" class="nav-tab<?php echo DoctorX_Hardening_Login_Admin::TAB === $tab ? ' nav-tab-active' : ''; ?>"<?php echo DoctorX_Hardening_Login_Admin::TAB === $tab ? ' aria-current="page"' : ''; ?>><?php esc_html_e( 'Sign-in extras and alerts', 'doctorx-hardening' ); ?></a>
				<a href="<?php echo esc_url( DoctorX_Hardening_Csp_Admin::url() ); ?>" class="nav-tab<?php echo DoctorX_Hardening_Csp::TAB === $tab ? ' nav-tab-active' : ''; ?>"<?php echo DoctorX_Hardening_Csp::TAB === $tab ? ' aria-current="page"' : ''; ?>><?php esc_html_e( 'Content policy reports', 'doctorx-hardening' ); ?></a>
				<a href="<?php echo esc_url( DoctorX_Hardening_Places::url() ); ?>" class="nav-tab<?php echo DoctorX_Hardening_Places::TAB === $tab ? ' nav-tab-active' : ''; ?>"<?php echo DoctorX_Hardening_Places::TAB === $tab ? ' aria-current="page"' : ''; ?>><?php esc_html_e( 'Where visitors come from', 'doctorx-hardening' ); ?></a>
				<a href="<?php echo esc_url( DoctorX_Hardening_Firewall_Admin::url() ); ?>" class="nav-tab<?php echo DoctorX_Hardening_Firewall_Admin::TAB === $tab ? ' nav-tab-active' : ''; ?>"<?php echo DoctorX_Hardening_Firewall_Admin::TAB === $tab ? ' aria-current="page"' : ''; ?>><?php esc_html_e( 'Firewall', 'doctorx-hardening' ); ?></a>
				<a href="<?php echo esc_url( DoctorX_Hardening_Scan::url() ); ?>" class="nav-tab<?php echo DoctorX_Hardening_Scan::TAB === $tab ? ' nav-tab-active' : ''; ?>"<?php echo DoctorX_Hardening_Scan::TAB === $tab ? ' aria-current="page"' : ''; ?>><?php esc_html_e( 'Scan', 'doctorx-hardening' ); ?></a>
			</nav>
			<?php
			if ( DoctorX_Hardening_Csp::TAB === $tab ) {
				DoctorX_Hardening_Csp_Admin::render();
				echo '</div>';
				return;
			}
			if ( DoctorX_Hardening_Places::TAB === $tab ) {
				DoctorX_Hardening_Places::render();
				echo '</div>';
				return;
			}
			if ( DoctorX_Hardening_Login_Admin::TAB === $tab ) {
				DoctorX_Hardening_Login_Admin::render();
				echo '</div>';
				return;
			}
			if ( DoctorX_Hardening_Firewall_Admin::TAB === $tab ) {
				DoctorX_Hardening_Firewall_Admin::render();
				echo '</div>';
				return;
			}
			if ( DoctorX_Hardening_Scan::TAB === $tab ) {
				DoctorX_Hardening_Scan_Admin::render();
				echo '</div>';
				return;
			}
			if ( '' !== $tab ) {
				DoctorX_Hardening_Guard_Admin::render();
				echo '</div>';
				return;
			}
			?>
			<p class="description"><?php esc_html_e( 'Small protections for a public site. They change what strangers can learn about your site and your accounts, and add a second step to signing in for those who want it.', 'doctorx-hardening' ); ?></p>
			<?php
			// Seen: the note about what is new for a site that came from 0.2.0 has done its job.
			if ( ! get_option( 'doctorx_hardening_seen_030' ) ) {
				update_option( 'doctorx_hardening_seen_030', 1, true ); // Loaded with the site's other settings: asked on every dashboard screen, it must not cost a query each time.
			}
			?>
			<form method="post" action="<?php echo esc_url( admin_url( 'options.php' ) ); ?>">
				<?php settings_fields( self::GROUP ); ?>
				<table class="form-table" role="presentation">
					<?php foreach ( self::protections() as $key => $text ) : ?>
						<tr>
							<th scope="row"><?php echo esc_html( $text[0] ); ?></th>
							<td>
								<label for="<?php echo esc_attr( 'drx-hardening-' . $key ); ?>">
									<input type="checkbox" id="<?php echo esc_attr( 'drx-hardening-' . $key ); ?>" name="<?php echo esc_attr( $name . '[' . $key . ']' ); ?>" value="1" <?php checked( ! empty( $settings[ $key ] ) ); ?><?php echo 'author_lookups' === $key && $left ? ' aria-describedby="drx-hardening-left-for-you"' : ''; ?>>
									<?php echo esc_html( $text[1] ); ?>
								</label>
								<?php if ( 'author_lookups' === $key && $left ) : ?>
									<p class="description" id="drx-hardening-left-for-you"><strong><?php esc_html_e( 'Left off for you to decide.', 'doctorx-hardening' ); ?></strong> <?php esc_html_e( 'DoctorX Hardening was switched on together with your other DoctorX plugins. This protection takes author pages away from visitors (a page that lists everything one person wrote), so it was not switched on for you. While the box is unticked, author pages and addresses like ?author=1 still show the sign-in names of your accounts. Tick the box if your site does not show author pages to visitors, then save. This note goes away the next time these settings are saved, ticked or not.', 'doctorx-hardening' ); ?></p>
								<?php endif; ?>
							</td>
						</tr>
					<?php endforeach; ?>
				</table>
				<?php self::two_step_summary(); ?>

				<h2 id="drx-security-txt"><?php esc_html_e( 'Whom to tell about a security problem', 'doctorx-hardening' ); ?></h2>
				<p class="description" style="max-width:760px"><?php esc_html_e( 'People who look for security problems, and the scanners that large companies run, check one address on every site first: /.well-known/security.txt. It is a short text file that says whom to tell (an internet standard, RFC 9116). Give a contact and this plugin serves the file. It carries a date so that nobody relies on an old address: a contact you give or change is good for 360 days. 30 days before that runs out you are reminded by email and here, and pressing Save then confirms it for another 360 days. A file past its date is taken down.', 'doctorx-hardening' ); ?></p>
				<table class="form-table" role="presentation">
					<tr>
						<th scope="row"><label for="drx-hardening-sec_contact"><?php esc_html_e( 'Contact', 'doctorx-hardening' ); ?></label></th>
						<td><input type="text" class="regular-text" id="drx-hardening-sec_contact" name="<?php echo esc_attr( $name . '[sec_contact]' ); ?>" value="<?php echo esc_attr( (string) $settings['sec_contact'] ); ?>">
							<p class="description"><?php esc_html_e( 'An email address that is read (for example security@your-domain), a web address on HTTPS, or a phone number with + and the country code. It is public. Empty: no file.', 'doctorx-hardening' ); ?></p></td>
					</tr>
					<tr>
						<th scope="row"><label for="drx-hardening-sec_contact2"><?php esc_html_e( 'Second contact (optional)', 'doctorx-hardening' ); ?></label></th>
						<td><input type="text" class="regular-text" id="drx-hardening-sec_contact2" name="<?php echo esc_attr( $name . '[sec_contact2]' ); ?>" value="<?php echo esc_attr( (string) $settings['sec_contact2'] ); ?>"></td>
					</tr>
					<tr>
						<th scope="row"><label for="drx-hardening-sec_policy"><?php esc_html_e( 'Your policy (optional)', 'doctorx-hardening' ); ?></label></th>
						<td><input type="url" class="regular-text" id="drx-hardening-sec_policy" name="<?php echo esc_attr( $name . '[sec_policy]' ); ?>" value="<?php echo esc_attr( (string) $settings['sec_policy'] ); ?>" placeholder="https://">
							<p class="description"><?php esc_html_e( 'The address of a page that says how you would like problems reported, if you have one.', 'doctorx-hardening' ); ?></p></td>
					</tr>
				</table>
				<?php DoctorX_Hardening_Activity_Admin::settings_section(); ?>
				<?php submit_button(); ?>
			</form>
			<?php DoctorX_Hardening_Activity_Admin::tools_section(); ?>
			<?php self::security_txt_status(); ?>
		</div>
		<?php
	}

	/** How many people who can change the site have two-step sign-in, and the way to one's own. */
	private static function two_step_summary() {
		if ( ! DoctorX_Hardening::is_on( 'two_step' ) || ! DoctorX_Hardening_Two_Step::available() ) {
			return;
		}
		$admins = get_users( array( 'capability' => 'manage_options', 'fields' => 'ID', 'number' => 200 ) );
		$with   = 0;
		foreach ( $admins as $id ) {
			if ( DoctorX_Hardening_Two_Step::is_on( (int) $id ) ) {
				++$with;
			}
		}
		echo '<p id="drx-two-step-summary" style="max-width:760px">';
		/* translators: 1: number of administrators with two-step sign-in, 2: number of administrators */
		echo esc_html( sprintf( __( 'Two-step sign-in: %1$d of %2$d administrators of this site have it on.', 'doctorx-hardening' ), $with, count( $admins ) ) );
		echo ' <a href="' . esc_url( DoctorX_Hardening_Two_Step::url() ) . '">' . esc_html( DoctorX_Hardening_Two_Step::is_on( get_current_user_id() ) ? __( 'Yours is on.', 'doctorx-hardening' ) : __( 'Set yours up.', 'doctorx-hardening' ) ) . '</a>';
		$changed = DoctorX_Hardening_Two_Step::key_changed_at();
		if ( $changed > time() - 30 * DAY_IN_SECONDS ) {
			// What is said is what was done: who was written to, who could not be, or nobody at all.
			$done = DoctorX_Hardening_Two_Step::key_change_result();
			$date = wp_date( get_option( 'date_format' ), $changed );
			$all  = $done['told'] + $done['missed'];
			$next = __( 'Codes from the apps can no longer be checked: each person signs in with a backup code and sets two-step sign-in up again. If somebody cannot, switch it off for them on their profile.', 'doctorx-hardening' );
			if ( $done['copy'] ) {
				/* translators: %s: date */
				$said = sprintf( __( 'On %s this site\'s security keys were found changed, and its address too, as on a copy of a site. Nobody was written to.', 'doctorx-hardening' ), $date ) . ' ' . $next;
			} elseif ( $done['missed'] > 0 ) {
				/* translators: 1: date, 2: how many people could not be told, 3: how many had two-step sign-in, 4: the names of those who could not be told */
				$said = sprintf( __( 'This site\'s security keys were changed on %1$s. People who had two-step sign-in then: %3$d. Could not be told by email: %2$d (the site\'s mail system did not take the message). Please tell them yourself: %4$s.', 'doctorx-hardening' ), $date, $done['missed'], $all, DoctorX_Hardening_Two_Step::names_line( $done['names'], $done['missed'] ) ) . ( $done['missed'] > count( $done['names'] ) ? ' ' . __( 'Not everybody is named here: each profile under Users says whether two-step sign-in is set up.', 'doctorx-hardening' ) : '' ) . ' ' . $next;
			} elseif ( $done['told'] > 0 ) {
				/* translators: 1: date, 2: number of people */
				$said = sprintf( _n( 'This site\'s security keys were changed on %1$s. The %2$d person who had two-step sign-in was told by email.', 'This site\'s security keys were changed on %1$s. The %2$d people who had two-step sign-in were told by email.', $done['told'], 'doctorx-hardening' ), $date, $done['told'] ) . ' ' . $next;
			} else {
				/* translators: %s: date */
				$said = sprintf( __( 'This site\'s security keys were changed on %s. Nobody had two-step sign-in on then, so nobody had to be told.', 'doctorx-hardening' ), $date );
			}
			echo ' <span id="drx-two-step-keys">' . esc_html( $said ) . '</span>';
		}
		if ( DoctorX_Hardening_Two_Step::keys_in_database() ) {
			echo ' <span id="drx-two-step-keys-db">' . esc_html__( 'On this site the security keys that protect everybody\'s two-step sign-in are kept in the database itself (wp-config.php has none, or still has its sample lines), so somebody who gets hold of a copy of the database gets those keys with it. Your web host can put fresh security keys into wp-config.php. Everybody then sets two-step sign-in up again, with a backup code.', 'doctorx-hardening' ) . '</span>';
		}
		if ( DoctorX_Hardening_Two_Step::bypassed() ) {
			echo ' <strong>' . esc_html__( 'Nobody is asked for a code right now: a line in wp-config.php (DOCTORX_HARDENING_NO_TWO_STEP) switches it off for everybody.', 'doctorx-hardening' ) . '</strong>';
		}
		echo '</p>';
	}

	/** What the file says right now, until when, and whether visitors can read it. */
	private static function security_txt_status() {
		$why  = DoctorX_Hardening_Security_Txt::why_not();
		$body = DoctorX_Hardening_Security_Txt::body();
		$test = DoctorX_Hardening_Hold::get_for( get_current_user_id(), 'sectest' );
		echo '<div id="drx-security-txt-status" style="max-width:760px">';
		if ( '' !== $body ) {
			echo '<p>';
			/* translators: 1: address of the file, 2: date */
			echo esc_html( sprintf( __( 'Your file is at %1$s and is good until %2$s:', 'doctorx-hardening' ), DoctorX_Hardening_Security_Txt::url(), wp_date( get_option( 'date_format' ), DoctorX_Hardening_Security_Txt::expires() ) ) );
			echo '</p><pre style="background:#fff;border:1px solid #c3c4c7;padding:10px;overflow:auto">' . esc_html( $body ) . '</pre>';
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="doctorx_hardening_sectest">';
			wp_nonce_field( 'doctorx_hardening_sectest' );
			echo '<button class="button">' . esc_html__( 'Check that visitors can read it', 'doctorx-hardening' ) . '</button></form>';
		} else {
			echo '<p><strong>' . esc_html__( 'No security.txt is being served.', 'doctorx-hardening' ) . '</strong> ' . esc_html( $why ) . '</p>';
		}
		if ( is_array( $test ) && isset( $test['said'] ) ) {
			DoctorX_Hardening_Hold::drop_for( get_current_user_id(), 'sectest' );
			echo '<div class="notice notice-' . ( ! empty( $test['ok'] ) ? 'success' : 'warning' ) . ' inline" id="drx-sectest-result"><p>' . esc_html( (string) $test['said'] ) . '</p></div>';
		}
		echo '</div>';
	}

	/**
	 * The attributes that make a form or a button ask first, in our own box (assets/ask.js, loaded here, on the
	 * screen that shows the question only; assets/ask-first.js listens for the marked forms and buttons), with the
	 * browser's box only where the box cannot be drawn.
	 *
	 * @param string $question What is asked.
	 * @param string $yes      The words on the button that goes ahead.
	 * @param string $on       'submit' (on a form) or 'click' (on a button that sends a form).
	 * @return string Attributes, escaped, with a leading space.
	 */
	public static function ask_first( $question, $yes, $on = 'submit' ) {
		if ( ! wp_script_is( 'drxh-ask-first', 'enqueued' ) ) {
			$url = plugins_url( 'assets/', DOCTORX_HARDENING_DIR . 'doctorx-hardening.php' );
			wp_enqueue_style( 'drxh-ask', $url . 'ask.css', array(), DOCTORX_HARDENING_VERSION );
			wp_enqueue_script( 'drxh-ask', $url . 'ask.js', array(), DOCTORX_HARDENING_VERSION, true );
			wp_add_inline_script( 'drxh-ask', 'window.drxhAskText = window.drxhAskText || ' . wp_json_encode( array( 'yes' => __( 'OK', 'doctorx-hardening' ), 'no' => __( 'Cancel', 'doctorx-hardening' ) ) ) . ';', 'before' );
			wp_enqueue_script( 'drxh-ask-first', $url . 'ask-first.js', array( 'drxh-ask' ), DOCTORX_HARDENING_VERSION, true );
		}
		return ' data-drx-ask="' . esc_attr( $question ) . '" data-drx-ask-yes="' . esc_attr( $yes ) . '" data-drxh-ask-first="' . ( 'click' === $on ? 'click' : 'submit' ) . '"';
	}
}
