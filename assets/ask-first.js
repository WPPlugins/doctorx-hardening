/* DoctorX Hardening: the forms and buttons marked data-drxh-ask-first ("submit" on a form, "click" on a button that
 * sends a form) ask first in our own box (window.drxhAsk, assets/ask.js), with the browser's box only where ours
 * cannot be drawn. The question is the element's data-drx-ask. */
( function () {
	'use strict';
	function ask( form, ev, button ) {
		var src = button || form;
		if ( window.drxhAsk ) {
			return window.drxhAsk( form, ev, button );
		}
		return window.confirm( src.getAttribute( 'data-drx-ask' ) || '' ); // eslint-disable-line no-alert -- ask.js is not there: the browser's box.
	}
	document.addEventListener( 'submit', function ( e ) {
		var form = e.target;
		if ( form && form.getAttribute && 'submit' === form.getAttribute( 'data-drxh-ask-first' ) && false === ask( form, e ) ) {
			e.preventDefault();
		}
	} );
	document.addEventListener( 'click', function ( e ) {
		var b = e.target && e.target.closest ? e.target.closest( '[data-drxh-ask-first="click"]' ) : null;
		if ( b && b.form && false === ask( b.form, e, b ) ) {
			e.preventDefault();
		}
	} );
} )();
