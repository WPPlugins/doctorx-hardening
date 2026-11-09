<?php
/**
 * security.txt (RFC 9116): a small text file at /.well-known/security.txt that tells somebody
 * who has found a security problem on the site whom to tell, before they tell anyone else.
 *
 * The file has the two fields the standard requires, Contact and Expires, and Canonical,
 * Preferred-Languages and (when given) Policy. It is served only while it is fresh: saving
 * the settings confirms the contact for 360 days (the standard recommends less than a year),
 * the owner is reminded 30 days before that runs out, and a file past its date is no longer
 * served, because the standard says a stale one should not be used.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Security_Txt {

	/** When the contact was last confirmed, and whether the reminder for this term went out. */
	const STATE = 'doctorx_hardening_security_txt';

	const VALID_DAYS  = 360;
	const REMIND_DAYS = 30;

	public static function init() {
		// Before WordPress works out which page was asked for: this is not a page.
		add_action( 'init', array( __CLASS__, 'maybe_serve' ), 0 );
		add_action( 'doctorx_hardening_daily', array( __CLASS__, 'maybe_remind' ) );
		add_action( 'init', array( __CLASS__, 'ensure_daily' ) );
		if ( is_admin() ) {
			add_action( 'admin_notices', array( __CLASS__, 'notice' ) );
		}
	}

	/** The reminder is looked at once a day. */
	public static function ensure_daily() {
		if ( ! wp_next_scheduled( 'doctorx_hardening_daily' ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'doctorx_hardening_daily' );
		}
	}

	/**
	 * A contact as the file needs it: a URI.
	 *
	 * @param string $raw An email address, a web address or a phone number, as the owner typed it.
	 * @return string mailto:, https: or tel: URI; '' when it is none of those (a web address must
	 *                be https; a phone number must start with + and its country code).
	 */
	public static function contact_uri( $raw ) {
		$raw = trim( (string) $raw );
		if ( '' === $raw ) {
			return '';
		}
		if ( 0 === stripos( $raw, 'mailto:' ) ) {
			$raw = substr( $raw, 7 );
		}
		if ( is_email( $raw ) ) {
			$at = strrpos( $raw, '@' );
			return 'mailto:' . rawurlencode( substr( $raw, 0, $at ) ) . '@' . strtolower( substr( $raw, $at + 1 ) );
		}
		if ( 0 === stripos( $raw, 'https://' ) ) {
			return self::https_url( $raw );
		}
		// A phone number the world can dial: with + and the country code, fifteen digits at most (the international numbering plan's limit).
		if ( preg_match( '/^(?:tel:)?\+[0-9][0-9 ().-]{6,24}$/i', $raw ) ) {
			$digits = (string) preg_replace( '/[^0-9]/', '', $raw );
			return strlen( $digits ) >= 8 && strlen( $digits ) <= 15 ? 'tel:+' . $digits : '';
		}
		return '';
	}

	/**
	 * A web address as the file may carry it: HTTPS, with a host, no name-and-password part,
	 * nothing that could start a new line. Checked by its shape alone, so that serving the
	 * file never waits on looking a name up.
	 *
	 * @param string $raw What was typed.
	 * @return string The address, or '' when it will not do.
	 */
	public static function https_url( $raw ) {
		$raw = trim( (string) $raw );
		if ( ! preg_match( '#^https://[^\s<>"\'\\\\]+$#i', $raw ) || preg_match( '/[\x00-\x20\x7f]/', $raw ) ) {
			return '';
		}
		$parts = wp_parse_url( $raw );
		if ( ! is_array( $parts ) || empty( $parts['host'] ) || isset( $parts['user'] ) || isset( $parts['pass'] ) || ! preg_match( '/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/i', (string) $parts['host'] ) || false === strpos( (string) $parts['host'], '.' ) ) {
			return '';
		}
		$clean = esc_url_raw( $raw, array( 'https' ) );
		return 0 === stripos( $clean, 'https://' ) ? $clean : '';
	}

	/** @return array confirmed (unix time, 0 = never), reminded (unix time of the reminder for this term, 0 = not yet). */
	public static function state() {
		$s = get_option( self::STATE, array() );
		$s = is_array( $s ) ? $s : array();
		return array( 'confirmed' => isset( $s['confirmed'] ) ? (int) $s['confirmed'] : 0, 'reminded' => isset( $s['reminded'] ) ? (int) $s['reminded'] : 0 );
	}

	/** The owner has just looked at the contact and saved it: good for another 360 days. */
	public static function confirm() {
		update_option( self::STATE, array( 'confirmed' => time(), 'reminded' => 0 ), false );
	}

	/** @return int Unix time the file runs out; 0 when the contact was never confirmed. */
	public static function expires() {
		$s = self::state();
		return $s['confirmed'] > 0 ? $s['confirmed'] + self::VALID_DAYS * DAY_IN_SECONDS : 0;
	}

	/** @return string[] The contact URIs from Settings, in order (none when nothing usable is set). */
	public static function contacts() {
		$set = DoctorX_Hardening::settings();
		$out = array();
		foreach ( array( 'sec_contact', 'sec_contact2' ) as $k ) {
			$uri = self::contact_uri( isset( $set[ $k ] ) ? $set[ $k ] : '' );
			if ( '' !== $uri && ! in_array( $uri, $out, true ) ) {
				$out[] = $uri;
			}
		}
		return $out;
	}

	/**
	 * Why this site cannot serve the file whatever its date, in words for the settings screen.
	 *
	 * @return string '' when it can.
	 */
	public static function not_here() {
		if ( ! self::contacts() ) {
			return __( 'No contact is set.', 'doctorx-hardening' );
		}
		$home = home_url( '/' );
		if ( 0 !== stripos( $home, 'https://' ) ) {
			return __( 'This site is not on HTTPS, and the standard says the file must be read over HTTPS. Your web host can switch HTTPS on. The file appears once the site\'s address starts with https://.', 'doctorx-hardening' );
		}
		if ( '' !== trim( (string) wp_parse_url( $home, PHP_URL_PATH ), '/' ) ) {
			return __( 'This site lives in a folder, and the file has to be at the very top of the domain, which this plugin cannot reach from a folder. Ask whoever runs the site at the top of the domain to put a security.txt there.', 'doctorx-hardening' );
		}
		return '';
	}

	/**
	 * Why the file is not being served, in words for the settings screen.
	 *
	 * @return string '' when it is being served.
	 */
	public static function why_not() {
		$here = self::not_here();
		if ( '' !== $here ) {
			return $here;
		}
		$exp = self::expires();
		if ( $exp <= 0 ) {
			return __( 'The contact has not been confirmed yet: press Save.', 'doctorx-hardening' );
		}
		if ( $exp <= time() ) {
			/* translators: %s: date */
			return sprintf( __( 'It ran out on %s and was taken down, because a file past its date should not be used. Check that the contact is still right and press Save.', 'doctorx-hardening' ), wp_date( get_option( 'date_format' ), $exp ) );
		}
		return '';
	}

	/** @return string The address the file is served at. */
	public static function url() {
		return home_url( '/.well-known/security.txt' );
	}

	/**
	 * The file.
	 *
	 * @return string '' when it is not being served.
	 */
	public static function body() {
		if ( '' !== self::why_not() ) {
			return '';
		}
		$set   = DoctorX_Hardening::settings();
		$host  = (string) wp_parse_url( home_url( '/' ), PHP_URL_HOST );
		$lines = array(
			'# Security contact for ' . $host,
			'# Found a security problem on this site? Please tell us here first.',
		);
		foreach ( self::contacts() as $uri ) {
			$lines[] = 'Contact: ' . $uri;
		}
		// The standard's date format (RFC 3339), written in the site's own time zone with its offset.
		// Made directly, not through wp_date(): no translation or filter may touch a date machines read.
		$lines[] = 'Expires: ' . ( new DateTimeImmutable( '@' . self::expires() ) )->setTimezone( wp_timezone() )->format( 'Y-m-d\TH:i:sP' );
		/**
		 * The languages reports can be read in (language tags such as "en" or "fr"; the standard
		 * gives their order no meaning).
		 *
		 * @param string[] $languages From the site's own language.
		 */
		$langs = (array) apply_filters( 'doctorx_hardening_security_txt_languages', array_values( array_unique( array( strtolower( (string) strtok( (string) get_locale(), '_' ) ), 'en' ) ) ) );
		$langs = array_values( array_filter( array_map( 'strval', $langs ), static function ( $l ) {
			return (bool) preg_match( '/^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*$/', $l );
		} ) );
		if ( $langs ) {
			$lines[] = 'Preferred-Languages: ' . implode( ', ', $langs );
		}
		$lines[] = 'Canonical: ' . self::url();
		$policy  = self::https_url( isset( $set['sec_policy'] ) ? $set['sec_policy'] : '' );
		if ( '' !== $policy ) {
			$lines[] = 'Policy: ' . $policy;
		}
		return implode( "\n", $lines ) . "\n";
	}

	/** @return string[] The header lines the file is sent with: plain text, never run as anything else. */
	public static function headers() {
		return array(
			'Content-Type: text/plain; charset=utf-8',
			'Cache-Control: public, max-age=3600',
			'X-Robots-Tag: noindex',
			'X-Content-Type-Options: nosniff',
		);
	}

	/** Answer a request for the file (or for its old place at the top of the site, by pointing to the new one). */
	public static function maybe_serve() {
		$uri  = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( (string) $_SERVER['REQUEST_URI'] ) ) : '';
		$path = (string) wp_parse_url( $uri, PHP_URL_PATH );
		if ( '/.well-known/security.txt' !== $path && '/security.txt' !== $path ) {
			return;
		}
		$body = self::body();
		if ( '' === $body ) {
			return; // Not served: WordPress answers "not found" as for any other address.
		}
		// The file says where it lives (Canonical), and one read from anywhere else should not be
		// trusted: a request for it at another name of the site (with or without www) is sent there.
		$host = isset( $_SERVER['HTTP_HOST'] ) ? strtolower( (string) preg_replace( '/:\d+$/', '', sanitize_text_field( wp_unslash( (string) $_SERVER['HTTP_HOST'] ) ) ) ) : '';
		$home = strtolower( (string) wp_parse_url( home_url( '/' ), PHP_URL_HOST ) );
		if ( '/security.txt' === $path || ( '' !== $host && '' !== $home && $host !== $home ) ) {
			wp_redirect( self::url(), 301 ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- the file's own address.
			exit;
		}
		// Nothing a caching or compressing plugin started may end up in a plain-text file.
		while ( ob_get_level() > 0 ) {
			ob_end_clean();
		}
		status_header( 200 );
		foreach ( self::headers() as $line ) {
			header( $line );
		}
		echo $body; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- plain text built above from validated parts.
		exit;
	}

	/** @return bool Whether the file is being served and runs out within thirty days. A file this site cannot serve at all has nothing to run out. */
	public static function ending_soon() {
		$exp = self::expires();
		return '' === self::not_here() && $exp > time() && $exp - time() < self::REMIND_DAYS * DAY_IN_SECONDS;
	}

	/** Daily: thirty days before the file runs out, tell the site's administrator once, by email. */
	public static function maybe_remind() {
		$s = self::state();
		if ( ! self::ending_soon() || $s['reminded'] > 0 ) {
			return;
		}
		$to = (string) get_option( 'admin_email' );
		if ( ! is_email( $to ) ) {
			return;
		}
		$site = wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES );
		$sent = wp_mail(
			$to,
			/* translators: %s: site name */
			sprintf( __( '[%s] Your security contact file runs out soon', 'doctorx-hardening' ), $site ),
			sprintf(
				/* translators: 1: date, 2: address of the settings screen */
				__( "The security.txt file of your site tells people who find a security problem whom to tell. It carries a date, so that nobody relies on an old address, and that date is %1\$s.\n\nPlease open Settings → Hardening, check that the contact is still the right one, and press Save. That keeps the file for another 360 days. If you do nothing, the file is taken down on that date.\n\n%2\$s\n", 'doctorx-hardening' ),
				wp_date( get_option( 'date_format' ), self::expires() ),
				DoctorX_Hardening_Admin::url()
			)
		);
		if ( $sent ) {
			// Marked as sent only when the mail system took it: otherwise tomorrow's run tries again.
			update_option( self::STATE, array( 'confirmed' => $s['confirmed'], 'reminded' => time() ), false );
		}
	}

	/** In the dashboard, for administrators: the same reminder, and a note when the file has run out. */
	public static function notice() {
		if ( ! current_user_can( 'manage_options' ) || '' !== self::not_here() || ! DoctorX_Hardening_Admin::notice_screen() ) {
			return; // No contact, or a site that could not serve the file anyway: nothing ran out. Or not a screen for notes.
		}
		$exp  = self::expires();
		$note = 'security_txt_' . (int) $exp; // Hidden for this date only: the next one is said again.
		if ( DoctorX_Hardening_Admin::hidden( $note ) ) {
			return;
		}
		if ( self::ending_soon() ) {
			/* translators: 1: date, 2: link to the settings screen */
			$text = sprintf( __( 'Your site\'s security.txt runs out on %1$s. Check that the contact is still right and press Save on %2$s to keep it for another 360 days.', 'doctorx-hardening' ), esc_html( wp_date( get_option( 'date_format' ), $exp ) ), '<a href="' . esc_url( DoctorX_Hardening_Admin::url() ) . '">' . esc_html__( 'Settings → Hardening', 'doctorx-hardening' ) . '</a>' );
		} elseif ( $exp > 0 && $exp <= time() ) {
			/* translators: 1: date, 2: link to the settings screen */
			$text = sprintf( __( 'Your site\'s security.txt ran out on %1$s and has been taken down. Check that the contact is still right and press Save on %2$s to put it back.', 'doctorx-hardening' ), esc_html( wp_date( get_option( 'date_format' ), $exp ) ), '<a href="' . esc_url( DoctorX_Hardening_Admin::url() ) . '">' . esc_html__( 'Settings → Hardening', 'doctorx-hardening' ) . '</a>' );
		} else {
			return;
		}
		echo '<div class="notice notice-warning is-dismissible"><p>' . wp_kses( $text, array( 'a' => array( 'href' => array() ) ) ) . DoctorX_Hardening_Admin::hide_link( $note ) . '</p></div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- hide_link() escapes its own parts.
	}

	/**
	 * Fetch the file the way a visitor would, to see whether the web server lets it through
	 * (some servers refuse every address with "/." in it before WordPress is asked).
	 *
	 * @return array ok (bool), said (string, for the screen).
	 */
	public static function self_test() {
		if ( '' !== self::why_not() ) {
			return array( 'ok' => false, 'said' => self::why_not() );
		}
		$res = wp_remote_get( self::url(), array( 'timeout' => 10, 'redirection' => 2 ) );
		if ( is_wp_error( $res ) ) {
			/* translators: 1: address of the file, 2: error message */
			return array( 'ok' => false, 'said' => sprintf( __( 'This server could not fetch its own file, which does not have to mean that visitors cannot: open %1$s in your browser to see. (What the server reported, for your web host: %2$s)', 'doctorx-hardening' ), self::url(), $res->get_error_message() ) );
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		$type = strtolower( (string) wp_remote_retrieve_header( $res, 'content-type' ) );
		$body = (string) wp_remote_retrieve_body( $res );
		// "Yes" only for this plugin's own file: a file of that name on the server, or an old copy in a cache, answers first.
		if ( 200 === $code && 0 === strpos( $type, 'text/plain' ) && trim( $body ) === trim( self::body() ) ) {
			/* translators: %s: address of the file */
			return array( 'ok' => true, 'said' => sprintf( __( 'Visitors can read it at %s.', 'doctorx-hardening' ), self::url() ) );
		}
		if ( 200 === $code ) {
			/* translators: %s: address of the file */
			return array( 'ok' => false, 'said' => sprintf( __( 'Something else answers at %s, not the file shown above: there may be a file of that name on the server already, or a cache is serving an older copy. If you have just changed the contact, a cache may keep the old file for up to an hour: check again then, or clear the cache. A file on the server wins over this setting. Ask your web host to remove it.', 'doctorx-hardening' ), self::url() ) );
		}
		/* translators: 1: address of the file, 2: HTTP status code */
		return array( 'ok' => false, 'said' => sprintf( __( 'The answer for %1$s was an error (number %2$d), not the file. Many web servers refuse every address that has "/." in it before WordPress is asked. Ask your web host to let /.well-known/security.txt through to WordPress.', 'doctorx-hardening' ), self::url(), $code ) );
	}
}
