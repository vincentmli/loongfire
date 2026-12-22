/*#############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2026  IPFire Team  <info@ipfire.org>                          #
#                                                                             #
# This program is free software: you can redistribute it and/or modify        #
# it under the terms of the GNU General Public License as published by        #
# the Free Software Foundation, either version 3 of the License, or           #
# (at your option) any later version.                                         #
#                                                                             #
# This program is distributed in the hope that it will be useful,             #
# but WITHOUT ANY WARRANTY; without even the implied warranty of              #
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the               #
# GNU General Public License for more details.                                #
#                                                                             #
# You should have received a copy of the GNU General Public License           #
# along with this program.  If not, see <http://www.gnu.org/licenses/>.       #
#                                                                             #
#############################################################################*/

"use strict";

/*
	Common behaviour of all pages

	Pages must not contain any inline JavaScript (the Content Security Policy
	does not allow it), so elements ask for behaviour with these attributes:

	<form data-confirm="Really?">
		Asks the user to confirm the question before the form is submitted

	<input type="checkbox" data-confirm="Really?">
		Asks the user to confirm the question before the checkbox is changed

	<button type="button" data-toggle="#id">, <a href="#" data-toggle="#id">
		Shows or hides the elements that match the selector

	<a href="#" data-check="#id">, <a href="#" data-uncheck="#id">
		Checks or unchecks all checkboxes inside the elements that match
		the selector

	<select data-enable="#id">, <input data-enable="#id">
		Enables the elements that match the selector when the field changes.
		For checkboxes they are only enabled while one of the checkboxes in
		the same form is checked.
*/

$(document).on("submit", "form[data-confirm]", function(event) {
	if (!window.confirm(this.dataset.confirm)) {
		event.preventDefault();
		event.stopImmediatePropagation();
	}
});

$(document).on("click", "input[type=checkbox][data-confirm]", function(event) {
	if (!window.confirm(this.dataset.confirm))
		event.preventDefault();
});

$(document).on("click", "[data-toggle]", function(event) {
	event.preventDefault();

	$(this.dataset.toggle).toggle();
});

$(document).on("click", "[data-check]", function(event) {
	event.preventDefault();

	$(this.dataset.check).find(":checkbox").prop("checked", true);
});

$(document).on("click", "[data-uncheck]", function(event) {
	event.preventDefault();

	$(this.dataset.uncheck).find(":checkbox").prop("checked", false);
});

$(document).on("change", "[data-enable]", function() {
	// A checkbox only enables the element while one of the checkboxes of its form is checked
	const enable = !$(this).is(":checkbox") || $(this.form).find(":checkbox:checked").length > 0;

	$(this.dataset.enable).prop("disabled", !enable);
});

/*
	Navigation
*/

$(function() {
	const navbar = $(".navbar");

	// Closes all open menus
	const close = function() {
		navbar.find(".has-dropdown.is-open").removeClass("is-open")
			.children("a[aria-expanded]").attr("aria-expanded", "false");
	};

	// The menu that is shown instead of the dropdowns on small screens
	navbar.on("click", ".navbar-burger", function() {
		const open = navbar.toggleClass("is-open").hasClass("is-open");

		$(this).attr("aria-expanded", open);
	});

	// Open and close the dropdowns by clicking or tapping (hovering is not
	// possible on touch screens)
	navbar.on("click", ".navbar-menu > .has-dropdown > a[href='#']", function(event) {
		event.preventDefault();

		const item = $(this).parent();
		const open = !item.hasClass("is-open");

		close();

		item.toggleClass("is-open", open);
		$(this).attr("aria-expanded", open);
	});

	// A dropdown that has been opened by clicking closes when the mouse leaves
	navbar.on("mouseleave", ".navbar-menu > .has-dropdown", function() {
		if (!navbar.hasClass("is-open"))
			close();
	});

	// Close the dropdowns when something else is clicked or Escape is pressed
	$(document).on("click", function(event) {
		if (!$(event.target).closest(".navbar").length)
			close();
	});

	$(document).on("keydown", function(event) {
		if (event.key !== "Escape")
			return;

		close();

		// Focus inside of a dropdown keeps it open
		if ($(document.activeElement).closest(".navbar").length)
			document.activeElement.blur();
	});
});

/*
	Bandwidth of the RED interface in the header

	Kay-Michael Köhler (michael@koehler.tk)
*/

var t_current;
var t_last = 0;
var rxb_current;
var rxb_last = 0;
var txb_current;
var txb_last = 0;

// Only refresh if the page shows the bandwidth
$(function() {
	if ($("#rx_kbs").length)
		refreshInetInfo();
});

function refreshInetInfo() {
	$.ajax({
		url: '/cgi-bin/speed.cgi',
		success: function(xml) {
			t_current = new Date();
			var t_diff = t_current - t_last;

			rxb_current = $("rxb", xml).text();
			var rxb_diff = rxb_current - rxb_last;
			rxb_last = rxb_current;

			var rx_bits = rxb_diff * 8192 / t_diff;
			var rx_fmt = format_bytes(rx_bits);

			txb_current = $("txb", xml).text();
			var txb_diff = txb_current - txb_last;
			txb_last = txb_current;

			var tx_bits = txb_diff * 8192 / t_diff;
			var tx_fmt = format_bytes(tx_bits);

			if (t_last != 0) {
				$("#rx_kbs").text(rx_fmt);
				$("#tx_kbs").text(tx_fmt);
			}

			t_last = t_current;
		}
	});

	window.setTimeout(refreshInetInfo, 2000);
}

function format_bytes(bytes) {
	var units = ["bit/s", "kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"];

	var unit = units[0];
	for (var i = 1; i < units.length; i++) {
		if (bytes < 1024)
			break;

		unit = units[i];
		bytes /= 1024;
	}

	// Round the output.
	bytes = bytes.toFixed(2);

	return bytes + " " + unit;
}

/*
	Graphs
*/

// All available time ranges
const rrdimg_ranges = ["hour", "day", "week", "month", "year"];

// The time range of all graphs on the page
let rrdimg_range = "day";

// Timer that reloads all graphs
let rrdimg_timer = undefined;

// The length of all time ranges (in seconds)
const rrdimg_range_lengths = {
	"hour"  : 3600,
	"day"   : 86400,
	"week"  : 7 * 86400,
	"month" : 31 * 86400,
	"year"  : 366 * 86400,
};

// Document loaded: Select the time range from the URL and load all graphs
$(function() {
	// Hide any time ranges for which no graph on the page has any data
	_rrdimg_hideRanges();

	const range = new URLSearchParams(window.location.search).get("range");

	_rrdimg_setRange(range);

	// The bar has a background when it sticks to the top of the window
	const ranges = document.querySelector('nav.graph-ranges');

	if (ranges && 'IntersectionObserver' in window) {
		new IntersectionObserver(function(entries) {
			ranges.classList.toggle('is-docked', entries[0].intersectionRatio < 1);
		}, { threshold: [1] }).observe(ranges);
	}

	// Change the time range when a button is being clicked
	$('nav.graph-ranges').on('click', 'button[data-range]', function() {
		_rrdimg_setRange(this.dataset.range, true);
	});

	// Render all graphs again in their new size when the window is being resized
	let resizeTimer = undefined;

	$(window).on('resize', function() {
		window.clearTimeout(resizeTimer);
		resizeTimer = window.setTimeout(_rrdimg_resize, 250);
	});

	// Load any graphs in a details section once it is being opened
	$('details').on('toggle', function() {
		if (this.open) {
			$(this).find('div.graph').each(function() {
				_rrdimg_reload($(this), true);
			});
		}
	});
});

//--- Internal functions ---

// Returns all time ranges that at least one graph on the page has data for
function _rrdimg_availableRanges() {
	let retention = 0;

	$('div.graph').each(function() {
		// Graphs that don't tell can show any range
		const r = parseInt(this.dataset.retention);

		retention = Math.max(retention, isNaN(r) ? Infinity : r);
	});

	// Show everything if there are no graphs
	if (!retention) {
		return rrdimg_ranges;
	}

	return rrdimg_ranges.filter(range => rrdimg_range_lengths[range] <= retention);
}

// Hides the buttons of all time ranges that cannot be shown
function _rrdimg_hideRanges() {
	const available = _rrdimg_availableRanges();

	$('nav.graph-ranges button[data-range]').each(function() {
		$(this).closest('li').toggle(available.includes(this.dataset.range));
	});
}

// Sets the time range of all graphs, reloads them and starts automatic reloading
// range: time range (day, hour, ...)
// updateURL: stores the range in the URL so that it can be bookmarked or shared
function _rrdimg_setRange(range, updateURL = false) {
	// Check range parameter, default to "day" on error
	if (! _rrdimg_availableRanges().includes(range)) {
		range = "day";
	}

	rrdimg_range = range;

	// Update button highlighting
	$('nav.graph-ranges button').removeClass('is-active');
	$(`nav.graph-ranges button[data-range="${range}"]`).addClass('is-active');

	// Store the range in the URL without reloading the page
	if (updateURL) {
		const url = new URL(window.location.href);
		url.searchParams.set("range", range);

		window.history.replaceState(window.history.state, "", url);
	}

	// Clear pending reload timer to prevent multiple image reloads
	if (rrdimg_timer !== undefined) {
		window.clearInterval(rrdimg_timer);
		rrdimg_timer = undefined;
	}

	// Determine auto reload interval (in seconds),
	// interval = 0 disables auto reloading
	let interval = 0;
	switch (range) {
		case 'hour':
			interval = 60;
			break;

		case 'day':
		case 'week':
			interval = 300;
			break;
	}

	// Start reload timer
	if (interval > 0) {
		rrdimg_timer = window.setInterval(_rrdimg_reloadAll, interval * 1000);
	}

	_rrdimg_reloadAll(true);
}

// Reloads all graphs on the page
// indicate: Show that the graphs are loading (not for the automatic reload)
function _rrdimg_reloadAll(indicate = false) {
	$('div.graph').each(function() {
		_rrdimg_reload($(this), indicate);
	});
}

// Reloads all graphs whose size has changed
function _rrdimg_resize() {
	$('div.graph').each(function() {
		const graphBox = $(this);
		const size = _rrdimg_size(graphBox);

		if (graphBox.data('width') !== size.width || graphBox.data('height') !== size.height) {
			_rrdimg_reload(graphBox);
		}
	});
}

// Returns the size of the image as it is being shown on the page
// (the size is defined by the stylesheet)
function _rrdimg_size(graphBox) {
	const image = graphBox.children('img').get(0);

	return _rrdimg_contentSize(image, image.clientWidth, image.clientHeight);
}

// Returns the size of the graph inside the image without its padding
function _rrdimg_contentSize(image, width, height) {
	const style = window.getComputedStyle(image);

	return {
		width  : Math.max(0, Math.round(width  - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight))),
		height : Math.max(0, Math.round(height - parseFloat(style.paddingTop)  - parseFloat(style.paddingBottom))),
	};
}

// Points the download links of a graph to the selected time range
// graphBox: jQuery object (graph element must be valid)
function _rrdimg_updateDownloads(graphBox) {
	const graph = graphBox.attr('data-graph');
	const object = graphBox.attr('data-object');

	graphBox.find('a[data-format]').each(function() {
		const params = new URLSearchParams({ graph: graph, range: rrdimg_range,
			format: this.dataset.format, download: 1 });
		if (object) {
			params.set("object", object);
		}

		this.href = `/cgi-bin/getrrdimage.cgi?${params}`;
	});
}

// Shows that a graph is loading until its image has arrived. The indicator
// only appears if it takes a moment so that quick graphs don't flicker.
// element: jQuery object that gets the class (graph box or overlay)
// image: jQuery object of the image
function _rrdimg_indicate(element, image, delay = 250) {
	window.clearTimeout(element.data('indicator'));

	const done = function() {
		window.clearTimeout(element.data('indicator'));
		element.removeClass('is-loading');
	};

	image.off('.indicator').one('load.indicator error.indicator', done);

	if (delay > 0) {
		element.data('indicator', window.setTimeout(() => element.addClass('is-loading'), delay));
	} else {
		element.addClass('is-loading');
	}
}

// Reload graph image, add timestamp to prevent caching
// graphBox: jQuery object (graph element must be valid)
// indicate: Show that the graph is loading (not for the automatic reload)
function _rrdimg_reload(graphBox, indicate = false) {
	_rrdimg_updateDownloads(graphBox);

	// Don't load any graphs that are hidden in a closed details section or tab
	if (graphBox.closest('details:not([open]), [hidden]').length) {
		return;
	}

	const graph = graphBox.attr('data-graph');
	const object = graphBox.attr('data-object');
	const timestamp = Date.now();

	// Render the image in the size that it is being shown
	const size = _rrdimg_size(graphBox);

	graphBox.data('width', size.width);
	graphBox.data('height', size.height);

	// Generate new image URL with timestamp
	const params = new URLSearchParams({ graph: graph, range: rrdimg_range, timestamp: timestamp });
	if (object) {
		params.set("object", object);
	}

	// Leave out the size if it is unknown so that the default will be used
	if (size.width && size.height) {
		params.set("width", size.width);
		params.set("height", size.height);
	}

	const imageUrl = `/cgi-bin/getrrdimage.cgi?${params}`;

	const image = graphBox.children('img').first();

	if (indicate) {
		_rrdimg_indicate(graphBox, image);
	}

	// Get graph image and set new URL
	image.attr('src', imageUrl);
}

// Opens a graph in an overlay that is as large as the window
// graphBox: jQuery object (graph element must be valid)
function _rrdimg_maximise(graphBox) {
	const graph = graphBox.attr('data-graph');
	const object = graphBox.attr('data-object');

	let dialog = document.getElementById('graph-lightbox');

	// Create the overlay when it is being used for the first time
	if (!dialog) {
		dialog = document.createElement('dialog');
		dialog.id = 'graph-lightbox';
		dialog.className = 'graph-lightbox';
		dialog.appendChild(document.createElement('img'));

		// Close the overlay when clicking anywhere
		dialog.addEventListener('click', () => dialog.close());

		document.body.appendChild(dialog);
	}

	// Render the graph in the size of the overlay
	const size = _rrdimg_contentSize(dialog.firstChild,
		window.innerWidth * 0.94, window.innerHeight * 0.94);

	const params = new URLSearchParams({ graph: graph, range: rrdimg_range,
		timestamp: Date.now(), width: size.width, height: size.height, title: 1 });
	if (object) {
		params.set("object", object);
	}

	const image = dialog.firstChild;

	image.alt = graphBox.children('img').attr('alt') || '';

	// Don't show the previous graph while the new one is loading
	image.removeAttribute('src');

	_rrdimg_indicate($(dialog), $(image), 0);

	image.src = `/cgi-bin/getrrdimage.cgi?${params}`;

	dialog.showModal();
}

// Maximise a graph when clicking on it
$(document).on('click', 'div.graph > img', function() {
	_rrdimg_maximise($(this).parent());
});

/*
	Pakfire
*/

// Pakfire Javascript functions (requires jQuery)
class PakfireJS {
	constructor() {
		//--- Public properties ---
		// Translation strings
		this.i18n = new PakfireI18N();

		//--- Private properties ---
		// Status flags (access outside constructor only with setter/getter)
		this._states = Object.create(null);
		this._states.running = false;
		this._states.reboot = false;
		this._states.failure = false;

		// Status refresh helper
		this._autoRefresh = {
			delay: 1000, //Delay between requests (minimum: 500, default: 1s)
			jsonAction: 'getstatus', //CGI POST action parameter
			timeout: 5000, //XHR timeout (0 to disable, default: 5s)

			delayTimer: null, //setTimeout reference
			jqXHR: undefined, //jQuery.ajax promise reference
			get runningDelay() { //Waiting for end of delay
				return (this.delayTimer !== null);
			},
			get runningXHR() { //Waiting for CGI response
				return (this.jqXHR && (this.jqXHR.state() === 'pending'));
			},
			get isRunning() {
				return (this.runningDelay || this.runningXHR);
			}
		};

		// Return to main screen helper
		this._pageReload = {
			delay: 1000, //Delay before page reload (default: 1s)
			enabled: false, //Reload disabled by default

			delayTimer: null, //setTimeout reference
			get isTriggered() { //Reload timer started
				return (this.delayTimer !== null);
			}
		};
	}

	//### Public properties ###

	// Note on using the status flags
	// running: Pakfire is performing a task.
	//    Writing "true" activates the periodic AJAX/JSON status polling, writing "false" stops polling.
	//    When the task has been completed, status polling stops and this returns to "false".
	//    The page can then be reloaded to go back to the main screen. Writing "false" does not trigger a reload.
	//    "refreshInterval" and "setupPageReload" can be used to adjust the respective behaviour.
	// reboot: An update requires a reboot.
	//    If set to "true", a link to the reboot menu is shown after the task is completed.
	// failure: An error has occured.
	//    To display the error log, the page does not return to the main screen.

	// Pakfire is running (true/false)
	set running(state) {
		if(this._states.running !== state) {
			this._states.running = state;
			this._states_onChange('running');
		}
	}
	get running() {
		return this._states.running;
	}

	// Reboot needed (true/false)
	set reboot(state) {
		if(this._states.reboot !== state) {
			this._states.reboot = state;
			this._states_onChange('reboot');
		}
	}
	get reboot() {
		return this._states.reboot;
	}

	// Error encountered (true/false)
	set failure(state) {
		if(this._states.failure !== state) {
			this._states.failure = state;
			this._states_onChange('failure');
		}
	}
	get failure() {
		return this._states.failure;
	}

	// Status refresh interval in ms
	set refreshInterval(delay) {
		if(delay < 500) {
			delay = 500; //enforce reasonable minimum
		}
		this._autoRefresh.delay = delay;
	}
	get refreshInterval() {
		return this._autoRefresh.delay;
	}

	// Configure page reload after successful task (returns to main screen)
	// delay: In ms
	setupPageReload(enabled, delay) {
		if(delay < 0) {
			delay = 0;
		}
		this._pageReload.delay = delay;
		this._pageReload.enabled = enabled;
	}

	// Document loaded (call once from jQuery.ready)
	documentReady() {
		// Status refresh late start
		if(this.running && (! this._autoRefresh.isRunning)) {
			this._autoRefresh_runNow();
		}
	}

	// Reload entire CGI page (clears POST/GET data from history)
	documentReload() {
		let url = window.location.origin + window.location.pathname;
		window.location.replace(url);
	}

	//### Private properties ###

	// Pakfire status change handler
	// property: Affected status (running, reboot, ...)
	_states_onChange(property) {
		// Always update UI
		if(this.running) {
			$('#pflog-status').text(this.i18n.get('working'));
			$('#pflog-action').empty();
		} else {
			if(this.failure) {
				$('#pflog-status').text(this.i18n.get('finished error'));
			} else {
				$('#pflog-status').text(this.i18n.get('finished'));
			}
			if(this.reboot) { //Enable return or reboot links in UI
				$('#pflog-action').html(this.i18n.get('link_return') + " &bull; " + this.i18n.get('link_reboot'));
			} else {
				$('#pflog-action').html(this.i18n.get('link_return'));
			}
		}

		// Start/stop status refresh if Pakfire started/stopped
		if(property === 'running') {
			if(this.running) {
				this._autoRefresh_runNow();
			} else {
				this._autoRefresh_clearSchedule();
			}
		}

		// Always stay in the log viewer if Pakfire failed
		if(property === 'failure') {
			if(this.failure) {
				this._pageReload_cancel();
			}
		}
	}

	//--- Status refresh scheduling functions ---

	// Immediately perform AJAX status refresh request
	_autoRefresh_runNow() {
		if(this._autoRefresh.runningXHR) {
			return; // Don't send multiple requests
		}
		this._autoRefresh_clearSchedule(); // Stop scheduled refresh, will send immediately

		// Send AJAX request, attach listeners
		this._autoRefresh.jqXHR = this._JSON_get(this._autoRefresh.jsonAction, this._autoRefresh.timeout);
		this._autoRefresh.jqXHR.done(function() { // Request succeeded
			if(this.running) { // Keep refreshing while Pakfire is running
				this._autoRefresh_scheduleRun();
			}
		});
		this._autoRefresh.jqXHR.fail(function() { // Request failed
			this._autoRefresh_scheduleRun(); // Try refreshing until valid status is received
		});
	}

	// Schedule next refresh
	_autoRefresh_scheduleRun() {
		if(this._autoRefresh.runningDelay || this._autoRefresh.runningXHR) {
			return; // Refresh already scheduled or in progress
		}
		this._autoRefresh.delayTimer = window.setTimeout(function() {
			this._autoRefresh.delayTimer = null;
			this._autoRefresh_runNow();
		}.bind(this), this._autoRefresh.delay);
	}

	// Stop scheduled refresh (can still be refreshed up to 1x if XHR is already sent)
	_autoRefresh_clearSchedule() {
		if(this._autoRefresh.runningDelay) {
			window.clearTimeout(this._autoRefresh.delayTimer);
			this._autoRefresh.delayTimer = null;
		}
	}

	// Start delayed page reload to return to main screen
	_pageReload_trigger() {
		if((! this._pageReload.enabled) || this._pageReload.isTriggered) {
			return; // Disabled or already started
		}
		this._pageReload.delayTimer = window.setTimeout(function() {
			this._pageReload.delayTimer = null;
			this.documentReload();
		}.bind(this), this._pageReload.delay);
	}

	// Stop scheduled reload
	_pageReload_cancel() {
		if(this._pageReload.isTriggered) {
			window.clearTimeout(this._pageReload.delayTimer);
			this._pageReload.delayTimer = null;
		}
	}

	//--- JSON request & data handling ---

	// Load JSON data from Pakfire CGI, using a POST request
	// action: POST paramter "json-[action]"
	// maxTime: XHR timeout, 0 = no timeout
	_JSON_get(action, maxTime = 0) {
		return $.ajax({
			url: '/cgi-bin/pakfire.cgi',
			method: 'POST',
			timeout: maxTime,
			context: this,
			data: {
				'ACTION': `json-${action}`,
				'CSRF_TOKEN': $('meta[name="csrf-token"]').attr('content')
			},
			dataType: 'json' //automatically check and convert result
		})
			.done(function(response) {
				this._JSON_process(action, response);
			});
	}

	// Process successful response from Pakfire CGI
	// action: POST paramter "json-[action]" used to send request
	// data: JSON data object
	_JSON_process(action, data) {
		// Pakfire status refresh
		if(action === this._autoRefresh.jsonAction) {
			// Update status flags
			this.running = (data['running'] != '0');
			this.reboot = (data['reboot'] != '0');
			this.failure = (data['failure'] != '0');

			// Update timer display
			if(this.running && data['running_since']) {
				$('#pflog-time').text(this.i18n.get('since') + " " + data['running_since']);
			} else {
				$('#pflog-time').empty();
			}

			// Print log messages
			let messages = "";
			data['messages'].forEach(function(line) {
				messages += `${line}\n`;
			});
			$('#pflog-messages').text(messages);

			// Pakfire finished without errors, return to main screen
			if((! this.running) && (! this.failure)) {
				this._pageReload_trigger();
			}
		}
	}
}

// Simple translation strings helper
// Format: {key: "translation"}
class PakfireI18N {
	constructor() {
		this._strings = Object.create(null); //Object without prototypes
	}

	// Get translation
	get(key) {
		if(Object.prototype.hasOwnProperty.call(this._strings, key)) {
			return this._strings[key];
		}
		return `(undefined string '${key}')`;
	}

	// Load key/translation object
	load(translations) {
		if(translations instanceof Object) {
			Object.assign(this._strings, translations);
		}
	}
}

//### Initialize Pakfire ###
const pakfire = new PakfireJS();

$(function() {
	// The log viewer of pakfire.cgi sends its translations and settings
	const config = document.getElementById("pakfire-config");

	if (config) {
		const settings = JSON.parse(config.textContent);

		pakfire.i18n.load(settings.i18n);

		// Return to the main screen when Pakfire has finished
		pakfire.setupPageReload(true, settings.reload);

		// Start automatic log refresh
		pakfire.running = true;
	}

	pakfire.documentReady();
});

/*
	Zone Configuration
*/

$(function() {
	if (!$("table.zoneconf").length)
		return;

	// The access of an interface to a zone (radio buttons for RED in PPP mode)
	$("table.zoneconf [data-zone][data-mac]").on("change", function() {
		highlightAccess(this);
	});

	// The mode of a zone
	$("table.zoneconf select[data-zone]:not([data-mac])").on("change", function() {
		changeZoneMode(this);
	});

	// STP of a zone (changeZoneMode() triggers a non-bubbling change event)
	$("table.zoneconf :checkbox[data-zone]").on("change", function() {
		changeEnableSTP(this);
	});
});

//zoneconf.cgi dynamic highlighting of interface access selection
//(called on the "change" event of selection elements)
function highlightAccess(selectObj) {
	if(!(selectObj && ('zone' in selectObj.dataset) && ('mac' in selectObj.dataset))) {
		return; //required parameters are missing
	}

	var zoneColor = selectObj.dataset.zone.trim().toLowerCase(); //zone color (red/green/blue/orange) CSS class

	function colorParentCell(obj, color, enabled = true) { //find nearest parent table cell of "obj" and set its CSS color class
		do {
			obj = obj.parentElement;
		} while(obj && (obj.nodeName.toUpperCase() !== 'TD'));
		if(obj && (['green', 'red', 'orange', 'blue'].includes(color))) {
			obj.classList.toggle(color, enabled);
		}
	}

	//handle other associated input fields
	if(selectObj.type.toUpperCase() === 'RADIO') { //this is a radio button group: clear all highlights
		let radios = document.getElementsByName(selectObj.name);
		radios.forEach(function(button) {
			if(button.nodeName.toUpperCase() === 'INPUT') { //make sure the found element is a button
				colorParentCell(button, zoneColor, false); //remove css
			}
		});
	} else { //this is a dropdown menu: enable/disable additional VLAN tag input box
		let tagInput = document.getElementById('TAG-' + selectObj.dataset.zone + '-' + selectObj.dataset.mac); //tag input element selector
		if(tagInput) {
			tagInput.disabled = (selectObj.value !== 'VLAN'); //enable tag input if VLAN mode selected
		}
	}

	//if interface is assigned, highlight table cell in zone color
	colorParentCell(selectObj, zoneColor, (selectObj.value !== 'NONE'));
}

//update zone mode
function changeZoneMode(selectObj) {
	if(!(selectObj && ('zone' in selectObj.dataset))) {
		return; //required parameters are missing
	}

	// STP enable checkbox
	let stpEnable = document.getElementById('STP-' + selectObj.dataset.zone);
	if(stpEnable) {
		stpEnable.disabled = (selectObj.value !== 'BRIDGE'); //STP is available if zone is in bridge mode
		stpEnable.checked = stpEnable.checked && (! stpEnable.disabled); //un-check if disabled
		stpEnable.dispatchEvent(new Event('change'));
	}
}

//STP enable checkbox change toggles priority input
function changeEnableSTP(inputObj) {
	if(!(inputObj && ('zone' in inputObj.dataset))) {
		return; //required parameters are missing
	}

	let priority = document.getElementById('STP-PRIORITY-' + inputObj.dataset.zone);
	if(priority) {
		priority.disabled = inputObj.disabled || (! inputObj.checked);
	}
}

/*
	Intrusion Prevention System
*/

// Shows or hides the rules of a rules file in the row below the link. The
// rules are requested from the server when they are shown for the first time.
$(document).on("click", "a[data-rules]", function(event) {
	event.preventDefault();

	const link = $(this);
	const rules = link.closest("tr").next("tr.details").children("td");

	// Shows or hides the rules that have been loaded
	const toggle = function(hidden) {
		rules.toggleClass("is-hidden", hidden);

		link.text(rules.hasClass("is-hidden") ? link.data("show") : link.data("hide"));
	};

	if (rules.data("loaded")) {
		toggle();
		return;
	}

	// Ignore clicks while the rules are loading
	if (rules.data("loading"))
		return;

	rules.data("loading", true);

	$.ajax({
		url: link.closest("form").prop("action"),
		method: "POST",
		data: {
			"CSRF_TOKEN": $("meta[name='csrf-token']").attr("content"),
			"RULESET_FILE": link.attr("data-rules")
		},
		dataType: "html"
	})
		.done(function(html) {
			// The answer is a fragment (and not a page, e.g. the login or an error)
			const fragment = $("<div>").append($.parseHTML(html)).children("div.ids-rules");

			if (fragment.length) {
				rules.empty().append(fragment);
				rules.data("loaded", true);
			} else {
				rules.text(link.data("error"));
			}
		})
		.fail(function() {
			rules.text(link.data("error"));
		})
		.always(function() {
			rules.data("loading", false);

			toggle(false);
		});
});

// Shows the field for the subscription code and the link to the website
// of the selected ruleset provider
$(function() {
	const data = document.getElementById("ids-providers");
	if (!data)
		return;

	const providers = JSON.parse(data.textContent);

	const update = function() {
		const provider = $("#PROVIDER").val();

		$(".subscription_code").toggle(providers.subscription.includes(provider));

		const website = document.getElementById("website");
		if (website)
			website.href = providers.urls[provider];
	};

	$("#PROVIDER").on("change", update);
	update();
});

/*
	OpenVPN
*/

// GCM ciphers authenticate themselves, so a hash algorithm cannot be
// chosen for net-to-net connections that use them
$(document).on("change", "#n2ncipher", function() {
	const gcm = ["AES-256-GCM", "AES-192-GCM", "AES-128-GCM"];

	$("#n2nhmac").prop("disabled", gcm.includes(this.value));
});

/*
	Proxy Accounting
*/

// The settings for mails are only shown when bills are sent by mail
$(document).on("change", "#accounting-usemail", function() {
	$("#accounting-mail").toggleClass("is-hidden", !this.checked);
});

/*
	Dynamic DNS
*/

// Shows the token instead of the username and password for the providers
// that support it
$(function() {
	const data = document.getElementById("ddns-token-providers");
	if (!data)
		return;

	const providers = JSON.parse(data.textContent);

	const update = function() {
		const token = providers.includes($("#SERVICE").val());

		$(".username, .password").toggle(!token);
		$(".token").toggle(token);

		// The server is only used by nsupdate
		$(".server").toggle($("#SERVICE").val() === "nsupdate");
	};

	$("#SERVICE").on("change", update);
	update();
});

/*
	Guardian
*/

// Shows the log file only for the facility "file" and doesn't offer
// debug messages in the system log
$(function() {
	const facility = $("#GUARDIAN_LOG_FACILITY");
	const level = $("#GUARDIAN_LOGLEVEL");

	if (!facility.length || !level.length)
		return;

	const update = function() {
		$(".GUARDIAN_LOGFILE").toggle(facility.val() === "file");

		$("#loglevel_debug").toggle(facility.val() !== "syslog");
		$("#logfacility_syslog").toggle(level.val() !== "debug");
	};

	facility.on("change", update);
	level.on("change", update);
	update();
});

/*
	Firewall Rules
*/

// Checks the radio button that has the name of the changed field as ID
// (e.g. the kind of source next to the select box with all sources)
function fw_checkRadio() {
	const radio = document.getElementById(this.name);

	if (radio && radio.type === "radio")
		radio.checked = true;
}

// Shows the field for the address if the address is selected as source or
// destination (the row of the field has the name of the select box as ID).
// The row keeps its room so that nothing below it moves.
function fw_updateKind() {
	$("#" + this.name + "-address").toggleClass("is-invisible", !/^(src|tgt)_addr$/.test($(this).val()));
}

// Shows the fields that the selected protocol needs
function fw_updateProtocol() {
	const protocol = $("#fw-rule #protocol").val();

	if (protocol === undefined)
		return;

	$("#PROTOCOL_TEMPLATE").toggle(protocol === "template");
	$("#PROTOCOL_PORTS").toggle(["TCP", "UDP"].includes(protocol));
	$("#PROTOCOL_ICMP_TYPES").toggle(protocol === "ICMP");
	$("#XDP_SYNPROXY").toggle(protocol === "TCP");
}

// NAT rules always accept: the other actions are disabled while NAT is used
// (and the action that has been chosen is selected again afterwards). The
// settings of NAT are disabled without NAT, but they keep their room.
function fw_updateNAT() {
	const nat = $("#USE_NAT").prop("checked");
	const actions = $("#actions input");

	if (nat) {
		if (!$("#actions").data("forced"))
			$("#actions").data({ forced: true, action: actions.filter(":checked").val() });

		actions.filter("[value=ACCEPT]").prop("checked", true);
		actions.not("[value=ACCEPT]").prop("disabled", true);
	} else if ($("#actions").data("forced")) {
		$("#actions").data("forced", false);
		actions.prop("disabled", false);

		const action = $("#actions").data("action");

		if (action)
			actions.filter("[value=" + action + "]").prop("checked", true);
	}

	$("#fw-rule .NAT :input").prop("disabled", !nat);

	fw_updateNATType();
}

// Only the settings of either destination or source NAT can be changed
function fw_updateNATType() {
	const nat = $("#USE_NAT").prop("checked");
	const dnat = ($("#fw-rule input[name=nat]:checked").val() === "dnat");

	$("#fw-rule tr.dnat select").prop("disabled", !nat || !dnat);
	$("#fw-rule tr.snat select").prop("disabled", !nat || dnat);
}

// Disabled fields are only for show, all of them are submitted as they were
// before so that the same is saved
$(document).on("submit", "#fw-rule", function() {
	$(this).find(":disabled").prop("disabled", false);

	// ... and they are disabled again if the form has not been submitted
	setTimeout(fw_updateNAT, 0);
});

// Shows the settings of the options that are enabled
function fw_updateOptions() {
	$(".TIME_CONSTRAINTS").toggle($("#USE_TIME_CONSTRAINTS").prop("checked"));
	$(".LIMIT_CON").toggle($("#USE_LIMIT_CONCURRENT_CONNECTIONS_PER_IP").prop("checked"));
	$(".RATELIMIT").toggle($("#USE_RATELIMIT").prop("checked"));
}

$(document).on("change", "#fw-rule #src_object, #fw-rule #tgt_object", fw_updateKind);
$(document).on("change", "#fw-rule #protocol", fw_updateProtocol);
$(document).on("change", "#fw-rule #USE_NAT", fw_updateNAT);
$(document).on("change", "#fw-rule input[name=nat]", fw_updateNATType);
$(document).on("change", "#USE_TIME_CONSTRAINTS, #USE_LIMIT_CONCURRENT_CONNECTIONS_PER_IP, #USE_RATELIMIT",
	fw_updateOptions);

$(function() {
	if (!$("#fw-rule").length)
		return;

	$("#fw-rule #src_object, #fw-rule #tgt_object").each(fw_updateKind);
	fw_updateProtocol();
	fw_updateNAT();
	fw_updateOptions();
});

/*
	Firewall Groups
*/

// Changing the select box of a kind of member checks its radio button
// (the handler is delegated so that it works while the page is still loading)
$(document).on("change", "#fwhosts-members select", fw_checkRadio);

// Shows the port or the ICMP type depending on the protocol of a service
function fwhosts_updateProtocol() {
	const ports = ["TCP", "UDP"].includes($("#fwhosts-service #protocol").val());

	$("#fwhosts-service tr.port").toggle(ports);
	$("#fwhosts-service tr.icmp-type").toggle(!ports);
}

$(document).on("change", "#fwhosts-service #protocol", fwhosts_updateProtocol);

$(function() {
	if ($("#fwhosts-service").length)
		fwhosts_updateProtocol();
});

/*
	Tabs (see Header::tabs())
*/

// Shows the panel of a tab and hides all others
function _tab_select(link, updateURL = false) {
	const tabs = $(link).closest(".tabs");

	tabs.find("a[data-tab]").each(function() {
		const active = (this === link);

		$(this).toggleClass("is-active", active).attr("aria-selected", active);
		$(this.hash).prop("hidden", !active);
	});

	// Graphs are not loaded while they are hidden
	$(link.hash).find("div.graph").each(function() {
		_rrdimg_reload($(this), true);
	});

	if (updateURL)
		history.replaceState(null, "", link.hash);
}

$(document).on("click", ".tabs a[data-tab]", function(event) {
	event.preventDefault();

	_tab_select(this, true);
});

$(function() {
	$(".tabs").each(function() {
		const links = $(this).find("a[data-tab]");

		// Tabs that are links to other pages do not need any handling
		if (!links.length)
			return;

		// Open the tab from the address, or the first one that has got an invalid field (or the first one)
		let link = links.filter(function() { return this.hash === window.location.hash; });

		if (!link.length)
			link = links.filter(function() { return $(this.hash).find(".is-invalid").length > 0; }).first();

		_tab_select((link.length ? link : links).get(0));
	});
});
