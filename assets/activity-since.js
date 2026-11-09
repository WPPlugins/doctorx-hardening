/**
 * DoctorX Hardening: on the activity record's screen, asks every 30 seconds whether newer events were recorded,
 * and shows the "new events" notice when there are (window.drxhActivitySince: url, top, said).
 */
( function () {
	var c = window.drxhActivitySince;
	if ( ! c || ! c.url ) {
		return;
	}
	function ask() {
		fetch( c.url + '&since_id=' + c.top, { credentials: 'same-origin' } ).then( function ( r ) {
			return r.json();
		} ).then( function ( j ) {
			if ( j && j.new_events > 0 ) {
				var b = document.getElementById( 'drx-a-since' );
				b.hidden = false;
				document.getElementById( 'drx-a-since-n' ).textContent = c.said + ' ' + j.new_events;
				document.getElementById( 'drx-a-since-show' ).hidden = false;
			}
		} ).catch( function () {} );
	}
	setInterval( ask, 30000 );
}() );
