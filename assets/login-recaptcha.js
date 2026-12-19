/* DoctorX Hardening: reCAPTCHA v3 on the sign-in, registration and lost-password forms (wp-login.php).
 * License: GPL-2.0-or-later.
 *
 * When a form is sent, Google is asked for a token for that form, the token goes into the form's hidden field, and
 * the form is sent. Nobody is kept waiting on Google: after four seconds the form is sent without a token (the site
 * then asks for a code sent by email instead of refusing). Only a form that carries the hidden field is touched.
 */
( function () {
	var cfg = window.drxhRecaptcha;
	if ( ! cfg || ! cfg.key || ! cfg.field ) {
		return;
	}
	var forms = { loginform: 'login', registerform: 'register', lostpasswordform: 'lostpassword' };
	Object.keys( forms ).forEach( function ( id ) {
		var f = document.getElementById( id );
		var field = f ? f.querySelector( 'input[name="' + cfg.field + '"]' ) : null;
		if ( ! field ) {
			return;
		}
		var busy = false;
		f.addEventListener( 'submit', function ( e ) {
			if ( field.value || ! window.grecaptcha || typeof window.grecaptcha.ready !== 'function' ) {
				return; // A token is there already, or Google's script did not load: the form goes as it is.
			}
			e.preventDefault();
			if ( busy ) {
				return;
			}
			busy = true;
			var sent = false;
			var send = function () {
				if ( sent ) {
					return;
				}
				sent = true;
				window.HTMLFormElement.prototype.submit.call( f );
			};
			var late = window.setTimeout( send, 4000 );
			try {
				window.grecaptcha.ready( function () {
					window.grecaptcha.execute( cfg.key, { action: forms[ id ] } ).then(
						function ( token ) {
							field.value = token || '';
							window.clearTimeout( late );
							send();
						},
						function () {
							window.clearTimeout( late );
							send();
						}
					);
				} );
			} catch ( err ) {
				window.clearTimeout( late );
				send();
			}
		} );
	} );
}() );
