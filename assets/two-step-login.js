/* DoctorX Hardening: the page that asks for the sign-in code (wp-login.php?action=drxh2fa).
 * License: GPL-2.0-or-later.
 *
 * A second press of the button while the first is on its way would send the same code twice: the second would find
 * it used, and say "not right" to somebody who typed it correctly. The button must not stay dead, though: it works
 * again when the first press was stopped by other code on the page, after eight seconds (the line was slow and the
 * person pressed Stop), and when the page is shown again with Back.
 */
( function () {
	var f = document.getElementById( 'loginform' );
	if ( ! f ) {
		return;
	}
	var late = 0;
	var free = function () {
		window.clearTimeout( late );
		f.removeAttribute( 'data-sent' );
	};
	f.addEventListener( 'submit', function ( e ) {
		if ( f.getAttribute( 'data-sent' ) ) {
			e.preventDefault();
			return;
		}
		f.setAttribute( 'data-sent', '1' );
		window.setTimeout( function () {
			if ( e.defaultPrevented ) {
				free();
			}
		}, 0 );
		window.clearTimeout( late );
		late = window.setTimeout( free, 8000 );
	} );
	window.addEventListener( 'pageshow', free );
} )();
