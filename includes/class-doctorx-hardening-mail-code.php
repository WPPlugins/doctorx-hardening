<?php
/**
 * "Email me a code instead" on the two-step sign-in page (off until switched on, on Hardening → Sign-in and server).
 *
 * For somebody whose phone is not at hand: after the right password, the code page offers to email a code of
 * eight digits to the account's own email address. It works once, for ten minutes, is kept only as a hash, and
 * every wrong try counts under the same limits as a wrong code from the app (five in fifteen minutes, twenty a day).
 * At most one email a minute and five per sign-in. Somebody who can read the account's email and knows its
 * password gets in this way: the settings screen says so before it is switched on.
 *
 * A texted code: when something on the site answers the filter doctorx_hardening_send_code_by_text (DoctorX AI
 * Receptionist can), the page offers that too. Nothing in this plugin sends a text by itself.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Mail_Code {

	const META   = '_drxh_mail_code';
	const LIFE   = 600;
	const GAP    = 60;
	const PER_SIGNIN = 5;

	/** @var bool True only while a code typed on the sign-in page is being checked. */
	public static $signin = false;

	/** @var string What the code page says after a code was sent. */
	public static $said = '';

	/**
	 * True only while a sign-in that asks for nothing but an emailed code is handled (the
	 * reCAPTCHA check of the sign-in extras found it doubtful): then the code is offered even
	 * where the switch below is off.
	 *
	 * @var bool
	 */
	public static $forced = false;

	public static function on() {
		return self::$forced || DoctorX_Hardening_Guard::on( 'mail_code' );
	}

	/**
	 * Was a code sent for this sign-in already?
	 *
	 * @param int    $user_id User.
	 * @param string $token   The value that names the sign-in.
	 * @return bool
	 */
	public static function sent_for( $user_id, $token ) {
		$st = get_user_meta( (int) $user_id, self::META, true );
		return is_array( $st ) && isset( $st['token'] ) && substr( hash( 'sha256', (string) $token ), 0, 16 ) === $st['token'] && ! empty( $st['until'] ) && (int) $st['until'] > time();
	}

	/** Could this be an emailed code (eight digits)? Never while the switch is off. */
	public static function looks( $typed ) {
		return self::on() && (bool) preg_match( '/^\d{8}$/', (string) preg_replace( '/[\s-]+/', '', (string) $typed ) );
	}

	private static function hash( $user_id, $code ) {
		return hash_hmac( 'sha256', (int) $user_id . '|' . $code, wp_salt( 'auth' ) . '|doctorx-hardening-mail-code' );
	}

	/**
	 * Is a texted code offered (something answers the filter)?
	 *
	 * @param int $user_id User.
	 * @return bool
	 */
	public static function text_offered( $user_id ) {
		/**
		 * Can a sign-in code be texted to this person? Answer true from a plugin that sends texts and knows the
		 * person's mobile number; it then gets doctorx_hardening_send_code_by_text to send it.
		 *
		 * @param bool $can     False by default.
		 * @param int  $user_id The person.
		 */
		return self::on() && (bool) apply_filters( 'doctorx_hardening_can_text_code', false, (int) $user_id );
	}

	/**
	 * Send a code to the person of a waiting sign-in.
	 *
	 * @param int    $user_id User.
	 * @param string $token   The waiting sign-in (limits are counted per sign-in).
	 * @param string $how     'mail' or 'text'.
	 * @return array ok (bool), said (what the page says).
	 */
	public static function send( $user_id, $token, $how = 'mail' ) {
		$user = get_userdata( (int) $user_id );
		if ( ! self::on() || ! $user ) {
			return array( 'ok' => false, 'said' => __( 'Codes by email are not offered on this site.', 'doctorx-hardening' ) );
		}
		$now  = time();
		$st   = get_user_meta( $user->ID, self::META, true );
		$st   = is_array( $st ) ? $st : array();
		$mark = substr( hash( 'sha256', (string) $token ), 0, 16 );
		$sent = ( isset( $st['token'] ) && $st['token'] === $mark ) ? (int) ( $st['n'] ?? 0 ) : 0;
		if ( ! empty( $st['at'] ) && (int) $st['at'] > $now - self::GAP ) {
			return array( 'ok' => false, 'said' => __( 'A code was sent less than a minute ago. Look for it, or ask again in a minute.', 'doctorx-hardening' ) );
		}
		if ( $sent >= self::PER_SIGNIN ) {
			return array( 'ok' => false, 'said' => __( 'Five codes were sent for this sign-in already. Start the sign-in again.', 'doctorx-hardening' ) );
		}
		$code = (string) random_int( 10000000, 99999999 );
		update_user_meta(
			$user->ID,
			self::META,
			array( 'h' => self::hash( $user->ID, $code ), 'until' => $now + self::LIFE, 'at' => $now, 'token' => $mark, 'n' => $sent + 1 )
		);
		$site = wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES );
		/* translators: 1: the code, 2: the site's name */
		$text = sprintf( __( 'Your sign-in code for %2$s is %1$s. It works once, for ten minutes. If you did not just sign in, somebody knows your password: change it now.', 'doctorx-hardening' ), $code, $site );
		// 0.13.1: what the page says follows what was done. A text asked for when it is no longer offered (a limit of the
		// texting plugin was reached after the page was shown) goes by email, and the page says so.
		$by = ( 'text' === $how && self::text_offered( $user->ID ) ) ? 'text' : 'mail';
		if ( 'text' === $by ) {
			/**
			 * Send a sign-in code by text message. Return true when it was handed to the texting service.
			 *
			 * @param bool   $sent    False by default.
			 * @param int    $user_id The person.
			 * @param string $text    The message (holds the code).
			 */
			$ok = (bool) apply_filters( 'doctorx_hardening_send_code_by_text', false, $user->ID, $text );
		} else {
			$ok = is_email( $user->user_email ) && wp_mail( $user->user_email, '[' . $site . '] ' . __( 'Your sign-in code', 'doctorx-hardening' ), $text . "\n\n" . home_url( '/' ) . "\n" );
		}
		if ( ! $ok ) {
			delete_user_meta( $user->ID, self::META );
			return array( 'ok' => false, 'said' => __( 'The code could not be sent. Use your authenticator app or a backup code.', 'doctorx-hardening' ) );
		}
		if ( 'text' === $by ) {
			return array( 'ok' => true, 'said' => __( 'A code of eight digits is on its way to your mobile phone by text. Type it below.', 'doctorx-hardening' ) );
		}
		/* translators: %s: the account's email address, partly hidden */
		return array( 'ok' => true, 'said' => sprintf( __( 'A code of eight digits is on its way to %s. Type it below.', 'doctorx-hardening' ), self::hidden_address( $user->user_email ) ) );
	}

	/** j•••@example.com */
	public static function hidden_address( $email ) {
		$parts = explode( '@', (string) $email, 2 );
		if ( 2 !== count( $parts ) ) {
			return '';
		}
		return mb_substr( $parts[0], 0, 1 ) . '•••@' . $parts[1];
	}

	/**
	 * Take an emailed code (used once). Only on the sign-in page.
	 *
	 * @param int    $user_id User.
	 * @param string $typed   What was typed.
	 * @return bool
	 */
	public static function take( $user_id, $typed ) {
		if ( ! self::$signin || ! self::looks( $typed ) ) {
			return false;
		}
		global $wpdb;
		$code = (string) preg_replace( '/[\s-]+/', '', (string) $typed );
		$st   = get_user_meta( (int) $user_id, self::META, true );
		if ( ! is_array( $st ) || empty( $st['h'] ) || (int) ( $st['until'] ?? 0 ) < time() || ! hash_equals( (string) $st['h'], self::hash( $user_id, $code ) ) ) {
			return false;
		}
		// Used up in one statement: the same code sent twice at the same moment signs in once.
		$gone = $wpdb->delete( $wpdb->usermeta, array( 'user_id' => (int) $user_id, 'meta_key' => self::META ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.SlowDBQuery
		wp_cache_delete( (int) $user_id, 'user_meta' );
		return (bool) $gone;
	}

	/**
	 * The buttons under the code form.
	 *
	 * @param string $action_url Where the code form posts.
	 * @param int    $user_id    Who is signing in.
	 */
	public static function buttons( $action_url, $user_id ) {
		if ( ! self::on() ) {
			return;
		}
		echo '<form method="post" action="' . esc_url( $action_url ) . '" id="drx-mail-code-form" style="margin-top:12px">';
		echo '<button type="submit" name="drx_send_code" value="mail" class="button button-secondary" id="drx-mail-code">' . ( self::$forced ? esc_html__( 'Email me a new code', 'doctorx-hardening' ) : esc_html__( 'Email me a code instead', 'doctorx-hardening' ) ) . '</button>';
		if ( self::text_offered( (int) $user_id ) ) {
			echo ' <button type="submit" name="drx_send_code" value="text" class="button button-secondary" id="drx-text-code">' . esc_html__( 'Text me a code', 'doctorx-hardening' ) . '</button>';
		}
		echo '</form>';
	}
}
