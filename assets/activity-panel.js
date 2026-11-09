/**
 * DoctorX Hardening: the "Activity" panel in the block editor (Simple History Premium's post activity panel).
 * Shows the newest events of the post being edited, read from the activity record's REST API. Plain script, no build.
 */
( function ( wp, cfg ) {
	if ( ! wp || ! wp.plugins || ! cfg ) {
		return;
	}
	var el = wp.element.createElement;
	var useState = wp.element.useState;
	var useEffect = wp.element.useEffect;
	var editor = wp.editor && wp.editor.PluginDocumentSettingPanel ? wp.editor : wp.editPost;
	if ( ! editor || ! editor.PluginDocumentSettingPanel ) {
		return;
	}
	function Panel() {
		var state = useState( null );
		var rows = state[ 0 ];
		var setRows = state[ 1 ];
		useEffect( function () {
			wp.apiFetch( { path: '/doctorx-hardening/v1/activity?object_id=' + cfg.post + '&per_page=10' } )
				.then( function ( r ) { setRows( Array.isArray( r ) ? r : [] ); } )
				.catch( function () { setRows( [] ); } );
		}, [] );
		var list;
		if ( null === rows ) {
			list = el( 'p', null, '…' );
		} else if ( ! rows.length ) {
			list = el( 'p', null, cfg.none );
		} else {
			list = el( 'ul', { className: 'drxh-activity-panel' }, rows.map( function ( r ) {
				return el( 'li', { key: r.id }, el( 'strong', null, r.who || '' ), ' ', r.message, el( 'br' ), el( 'small', null, r.when || r.last_gmt ) );
			} ) );
		}
		return el( editor.PluginDocumentSettingPanel, { name: 'drxh-activity', title: cfg.title }, list, el( 'p', null, el( 'a', { href: cfg.url }, cfg.all ) ) );
	}
	wp.plugins.registerPlugin( 'drxh-activity-panel', { render: Panel } );
} )( window.wp, window.drxhActivityPanel );
