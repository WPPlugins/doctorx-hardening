/* DoctorX Hardening: draw the QR code for an authenticator app, in the browser (the key in it is sent nowhere), and
 * the backup codes' print button. */
( function () {
	'use strict';
	// "Print this screen" beside the backup codes.
	document.addEventListener( 'click', function ( e ) {
		var b = e.target && e.target.closest ? e.target.closest( '[data-drxh-print]' ) : null;
		if ( b ) {
			e.preventDefault();
			window.print();
		}
	} );
	var box = document.getElementById( 'drx-qr' );
	if ( ! box || typeof window.qrcode !== 'function' ) {
		return;
	}
	try {
		var qr = window.qrcode( 0, 'M' );
		qr.addData( box.getAttribute( 'data-uri' ) );
		qr.make();
		box.innerHTML = qr.createSvgTag( 5, 20 );
		var svg = box.querySelector( 'svg' );
		if ( svg ) {
			svg.setAttribute( 'role', 'img' );
			svg.setAttribute( 'aria-label', box.getAttribute( 'data-label' ) || 'QR code' );
			svg.style.maxWidth = '100%';
			svg.style.height = 'auto';
		}
	} catch ( e ) {
		box.textContent = '';
	}
} )();
