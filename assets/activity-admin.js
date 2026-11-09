/* DoctorX Hardening: the activity record's screens. A list marked data-drxh-submit sends its form when it changes
 * (History insights' period). */
( function () {
	'use strict';
	document.addEventListener( 'change', function ( e ) {
		var el = e.target;
		if ( el && el.form && el.hasAttribute && el.hasAttribute( 'data-drxh-submit' ) ) {
			HTMLFormElement.prototype.submit.call( el.form );
		}
	} );
} )();
