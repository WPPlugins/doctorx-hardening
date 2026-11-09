/* DoctorX: our own "are you sure?" box on staff screens, in place of the browser's confirm() and prompt().
 * License: GPL-2.0-or-later. The same box ships in several DoctorX products. This copy is DoctorX Hardening's own (window.drxhAsk).
 *
 * A browser box stops the page: nothing else on the screen can be read, pointed at or captured while it is open
 * (DoctorX AI Talk, a screen reader's place, a screenshot), and its words and buttons are the browser's, not ours.
 * (BuyRealty, 21 Oct 2026; the same approach as DoctorX e-Sign's assets/ask.js.)
 *
 *  - Forms and buttons ask first through window.drxhAsk(form, event, button), called by a listener (in DoctorX
 *    Hardening: assets/ask-first.js, for the elements marked data-drxh-ask-first), with the browser's box only where
 *    the box cannot be drawn. The words come from data-drx-ask (and data-drx-ask-yes,
 *    data-drx-ask-no, data-drx-ask-title) on the button or the form. Yes sends the form again with the same button
 *    (requestSubmit), so the button's own name and value still go; Cancel or Escape sends nothing.
 *  - Scripts ask with window.drxhAsk.box({ title, body, yes, no, word, onYes, onNo }). With word, the person types
 *    that word before Yes can be pressed (in place of a prompt()).
 *  - While the box is open, window.drxhAsk.open() is true.
 *  - window.drxhAskText = { yes, no } (set by the product, translated) gives the buttons' words when a caller has none.
 *  - Its look is in assets/ask.css, loaded with it.
 *  - Keyboard and screen readers: a modal <dialog> (focus stays inside, Escape is Cancel), named by its title or its
 *    question, the safe answer (Cancel) focused first, or the typing field when a word is asked for.
 */
( function () {
	'use strict';
	if ( window.drxhAsk ) {
		return;
	}
	var dlg = null;
	var pass = null; // The form allowed through once, after Yes.
	var uid = 'drx-ask-' + Math.random().toString( 36 ).slice( 2, 8 );

	function build() {
		if ( dlg ) {
			return dlg;
		}
		if ( typeof window.HTMLDialogElement !== 'function' || ! document.body ) {
			return null;
		}
		dlg = document.createElement( 'dialog' );
		dlg.className = 'drx-ask';
		dlg.innerHTML = '<form method="dialog"><h2 id="' + uid + '-t"></h2><p id="' + uid + '-b"></p>'
			+ '<p class="drx-ask-word"><label for="' + uid + '-w"></label><br><input type="text" id="' + uid + '-w" autocomplete="off" spellcheck="false"></p>'
			+ '<p class="drx-ask-do"><button type="submit" value="no" class="button" data-no></button> '
			+ '<button type="submit" value="yes" class="button button-primary" data-yes></button></p></form>';
		document.body.appendChild( dlg );
		return dlg;
	}

	function box( o ) {
		o = o || {};
		var d = build();
		if ( ! d ) {
			if ( o.word ) {
				var typed = window.prompt( o.body || '' ); // eslint-disable-line no-alert -- no <dialog> in this browser: its own box, as before.
				if ( typed === o.word ) {
					if ( o.onYes ) { o.onYes( typed ); }
				} else if ( o.onNo ) {
					o.onNo();
				}
				return;
			}
			if ( window.confirm( o.body || '' ) ) { // eslint-disable-line no-alert -- no <dialog> in this browser: its own box, as before.
				if ( o.onYes ) { o.onYes(); }
			} else if ( o.onNo ) {
				o.onNo();
			}
			return;
		}
		var t = d.querySelector( 'h2' );
		var b = d.querySelector( '#' + uid + '-b' );
		var wp = d.querySelector( '.drx-ask-word' );
		var w = d.querySelector( '#' + uid + '-w' );
		var yes = d.querySelector( '[data-yes]' );
		t.textContent = o.title || '';
		t.hidden = ! o.title;
		b.textContent = o.body || '';
		// The box's name: its title, or else its question (a dialog with no name is announced as just "dialog").
		d.setAttribute( 'aria-labelledby', o.title ? t.id : b.id );
		if ( o.title ) {
			d.setAttribute( 'aria-describedby', b.id );
		} else {
			d.removeAttribute( 'aria-describedby' );
		}
		var said = window.drxhAskText || {}; // The words of the site's language, from the product that loaded this file.
		yes.textContent = o.yes || said.yes || 'OK';
		d.querySelector( '[data-no]' ).textContent = o.no || said.no || 'Cancel';
		wp.hidden = ! o.word;
		w.value = '';
		w.oninput = null;
		yes.disabled = false;
		if ( o.word ) {
			wp.querySelector( 'label' ).textContent = o.wordLabel || o.word;
			yes.disabled = true;
			w.oninput = function () {
				yes.disabled = w.value !== o.word;
			};
			w.onkeydown = function ( e ) {
				if ( 'Enter' === e.key ) {
					// Enter in the field would press the form's first button (Cancel): the right word answers yes, the wrong
					// one does nothing.
					e.preventDefault();
					if ( w.value === o.word ) {
						d.close( 'yes' );
					}
				}
			};
		}
		d.returnValue = '';
		d.onclose = function () {
			var answer = d.returnValue;
			d.onclose = null;
			if ( 'yes' === answer && ( ! o.word || w.value === o.word ) ) {
				if ( o.onYes ) { o.onYes( o.word ? w.value : undefined ); }
			} else if ( o.onNo ) {
				o.onNo();
			}
		};
		d.showModal();
		( o.word ? w : d.querySelector( '[data-no]' ) ).focus(); // The safe answer, or the word, has the focus.
	}

	function attr( el, name ) {
		return el && el.getAttribute ? ( el.getAttribute( name ) || '' ) : '';
	}

	var ask = function ( form, ev, button ) {
		if ( ! form ) {
			return true;
		}
		if ( pass === form ) {
			pass = null;
			return true;
		}
		var src = button || ( ev && ev.submitter ) || form;
		var say = attr( src, 'data-drx-ask' ) || attr( form, 'data-drx-ask' );
		if ( ! build() ) {
			return window.confirm( say ); // eslint-disable-line no-alert -- no <dialog> in this browser: its own box, as before.
		}
		if ( ev && ev.preventDefault ) {
			ev.preventDefault();
		}
		var submitter = button || ( ev && ev.submitter ) || null;
		box( {
			title: attr( src, 'data-drx-ask-title' ) || attr( form, 'data-drx-ask-title' ),
			body: say,
			yes: attr( src, 'data-drx-ask-yes' ) || attr( form, 'data-drx-ask-yes' ),
			no: attr( src, 'data-drx-ask-no' ) || attr( form, 'data-drx-ask-no' ),
			onYes: function () {
				pass = form;
				if ( typeof form.requestSubmit === 'function' ) {
					form.requestSubmit( submitter && submitter.form === form ? submitter : undefined );
					pass = null; // The submit event ran inside requestSubmit(); a form a field check held back asks again.
					return;
				}
				pass = null;
				if ( submitter && submitter.name ) {
					var h = document.createElement( 'input' );
					h.type = 'hidden';
					h.name = submitter.name;
					h.value = submitter.value;
					form.appendChild( h );
				}
				HTMLFormElement.prototype.submit.call( form ); // The form's own submit: a field named "submit" hides that property.
			}
		} );
		return false;
	};
	ask.box = box;
	ask.open = function () {
		return !! ( dlg && dlg.open );
	};
	window.drxhAsk = ask;
}() );
